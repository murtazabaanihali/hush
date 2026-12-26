mod theme;
mod ui;

use std::io::{self, Stdout};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use zeroize::Zeroizing;

use crate::audit::{run_audit, AuditReport};
use crate::clipboard;
use crate::config::{Config, GeneratorConfig};
use crate::error::Result;
use crate::generator::{generate_passphrase, generate_password};
use crate::model::{parse_tags, CustomField, Entry, FieldKind};
use crate::portability::{
    export_to_path, is_encrypted_file, merge_entries, read_entries_from_path, ConflictMode,
    ExportFormat, ImportFormat,
};
use crate::vault::VaultSession;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Unlock,
    Main,
    EntryForm,
    Generator,
    Audit,
    Export,
    Import,
    Settings,
    ConfirmDelete,
    Help,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub message: String,
    pub is_error: bool,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub struct ClipboardTimer {
    pub label: String,
    pub hash: [u8; 32],
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormField {
    Title,
    Username,
    Password,
    Url,
    Tags,
    Favorite,
    Notes,
    CustomFields,
    SaveButton,
}

impl FormField {
    pub fn next(self) -> Self {
        match self {
            Self::Title => Self::Username,
            Self::Username => Self::Password,
            Self::Password => Self::Url,
            Self::Url => Self::Tags,
            Self::Tags => Self::Favorite,
            Self::Favorite => Self::Notes,
            Self::Notes => Self::CustomFields,
            Self::CustomFields => Self::SaveButton,
            Self::SaveButton => Self::Title,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Title => Self::SaveButton,
            Self::Username => Self::Title,
            Self::Password => Self::Username,
            Self::Url => Self::Password,
            Self::Tags => Self::Url,
            Self::Favorite => Self::Tags,
            Self::Notes => Self::Favorite,
            Self::CustomFields => Self::Notes,
            Self::SaveButton => Self::CustomFields,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EntryFormState {
    pub editing_id: Option<String>,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub tags: String,
    pub favorite: bool,
    pub notes: String,
    pub custom_fields: Vec<CustomField>,
    pub selected_cf: usize,
    pub cf_adding: bool,
    pub cf_name: String,
    pub cf_value: String,
    pub cf_kind: FieldKind,
    pub cf_step: u8, // 0 = name, 1 = value, 2 = kind
    pub active: FormField,
    pub reveal_password: bool,
    pub error: Option<String>,
}

impl EntryFormState {
    pub fn new_empty() -> Self {
        Self {
            editing_id: None,
            title: String::new(),
            username: String::new(),
            password: String::new(),
            url: String::new(),
            tags: String::new(),
            favorite: false,
            notes: String::new(),
            custom_fields: Vec::new(),
            selected_cf: 0,
            cf_adding: false,
            cf_name: String::new(),
            cf_value: String::new(),
            cf_kind: FieldKind::Secret,
            cf_step: 0,
            active: FormField::Title,
            reveal_password: false,
            error: None,
        }
    }

    pub fn from_entry(entry: &Entry) -> Self {
        Self {
            editing_id: Some(entry.id.clone()),
            title: entry.title.clone(),
            username: entry.username.clone(),
            password: entry.password.clone(),
            url: entry.url.clone(),
            tags: entry.tags.join(", "),
            favorite: entry.favorite,
            notes: entry.notes.clone(),
            custom_fields: entry.custom_fields.clone(),
            selected_cf: 0,
            cf_adding: false,
            cf_name: String::new(),
            cf_value: String::new(),
            cf_kind: FieldKind::Secret,
            cf_step: 0,
            active: FormField::Title,
            reveal_password: false,
            error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GeneratorModalState {
    pub passphrase_mode: bool,
    pub config: GeneratorConfig,
    pub preview: String,
}

#[derive(Debug, Clone)]
pub struct ExportModalState {
    pub format: ExportFormat,
    pub path: String,
    pub password: String,
    pub active_field: u8, // 0 = format, 1 = path, 2 = password
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ImportModalState {
    pub path: String,
    pub password: String,
    pub conflict: ConflictMode,
    pub active_field: u8, // 0 = path, 1 = conflict, 2 = password
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SettingsModalState {
    pub clipboard_ttl: String,
    pub auto_lock: String,
    pub gen_length: String,
    pub max_age_days: String,
    pub min_entropy: String,
    pub backup_on_save: bool,
    pub active_field: u8, // 0..=5
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditListItem {
    pub entry_id: String,
    pub badge: String,
    pub detail: String,
    pub severity: u8, // 2 = danger, 1 = warn
}

pub struct App {
    pub cfg: Config,
    pub vault_path: PathBuf,
    pub session: Option<VaultSession>,
    pub screen: Screen,
    pub should_quit: bool,

    // Unlock
    pub unlock_input: Zeroizing<String>,
    pub unlock_error: Option<String>,
    pub unlock_attempts: u32,

    // Main vault state
    pub search_query: String,
    pub search_focused: bool,
    pub favorites_only: bool,
    pub filtered: Vec<usize>,
    pub selected: usize,
    pub reveal_secret: bool,
    pub selected_custom_field: Option<usize>,

    // Cached health report
    pub audit_report: Option<AuditReport>,
    pub audit_items: Vec<AuditListItem>,
    pub audit_selected: usize,

    // Timers & feedback
    pub last_activity: Instant,
    pub clipboard_timer: Option<ClipboardTimer>,
    pub toast: Option<Toast>,

    // Modals
    pub form: EntryFormState,
    pub gen_modal: GeneratorModalState,
    pub export_modal: ExportModalState,
    pub import_modal: ImportModalState,
    pub settings_modal: SettingsModalState,
}

impl App {
    pub fn new(cfg: Config, vault_path: PathBuf) -> Self {
        let preview = generate_password(&cfg.generator).unwrap_or_default();
        let gen_cfg = cfg.generator.clone();
        let settings_modal = SettingsModalState {
            clipboard_ttl: cfg.clipboard_ttl_secs.to_string(),
            auto_lock: cfg.auto_lock_secs.to_string(),
            gen_length: cfg.generator.length.to_string(),
            max_age_days: cfg.audit.max_password_age_days.to_string(),
            min_entropy: format!("{:.0}", cfg.audit.min_entropy_bits),
            backup_on_save: cfg.backup_on_save,
            active_field: 0,
            error: None,
        };
        Self {
            cfg,
            vault_path,
            session: None,
            screen: Screen::Unlock,
            should_quit: false,
            unlock_input: Zeroizing::new(String::new()),
            unlock_error: None,
            unlock_attempts: 0,
            search_query: String::new(),
            search_focused: false,
            favorites_only: false,
            filtered: Vec::new(),
            selected: 0,
            reveal_secret: false,
            selected_custom_field: None,
            audit_report: None,
            audit_items: Vec::new(),
            audit_selected: 0,
            last_activity: Instant::now(),
            clipboard_timer: None,
            toast: None,
            form: EntryFormState::new_empty(),
            gen_modal: GeneratorModalState {
                passphrase_mode: false,
                config: gen_cfg,
                preview,
            },
            export_modal: ExportModalState {
                format: ExportFormat::Hush,
                path: "hush-backup.hush".to_string(),
                password: String::new(),
                active_field: 0,
                error: None,
            },
            import_modal: ImportModalState {
                path: String::new(),
                password: String::new(),
                conflict: ConflictMode::Skip,
                active_field: 0,
                error: None,
            },
            settings_modal,
        }
    }

    pub fn set_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            message: msg.into(),
            is_error,
            expires_at: Instant::now() + Duration::from_secs(4),
        });
    }

    pub fn refresh_filtered(&mut self) {
        let Some(session) = &self.session else {
            self.filtered.clear();
            return;
        };
        self.filtered =
            session
                .data
                .filtered_indices(&self.search_query, None, self.favorites_only);
        if self.filtered.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.filtered.len() {
            self.selected = self.filtered.len() - 1;
        }
        self.selected_custom_field = None;
    }

    pub fn refresh_audit(&mut self) {
        let Some(session) = &self.session else {
            self.audit_report = None;
            self.audit_items.clear();
            return;
        };
        let report = run_audit(&session.data, &self.cfg.audit);
        let mut items = Vec::new();
        for e in &report.empty {
            items.push(AuditListItem {
                entry_id: e.id.clone(),
                badge: "EMPTY".to_string(),
                detail: format!("{} — no password set", e.title),
                severity: 2,
            });
        }
        for g in &report.reused {
            for e in &g.entries {
                items.push(AuditListItem {
                    entry_id: e.id.clone(),
                    badge: format!("REUSED x{}", g.count),
                    detail: format!("{} ({})", e.title, e.username),
                    severity: 2,
                });
            }
        }
        for w in &report.weak {
            let pat = if w.has_common_pattern {
                " · common pattern"
            } else {
                ""
            };
            items.push(AuditListItem {
                entry_id: w.entry.id.clone(),
                badge: "WEAK".to_string(),
                detail: format!(
                    "{} — ~{:.0} bits ({}{})",
                    w.entry.title, w.entropy_bits, w.strength, pat
                ),
                severity: if w.entropy_bits < 40.0 { 2 } else { 1 },
            });
        }
        for o in &report.old {
            items.push(AuditListItem {
                entry_id: o.entry.id.clone(),
                badge: "OLD".to_string(),
                detail: format!("{} — {} days old", o.entry.title, o.age_days),
                severity: 1,
            });
        }
        for c in &report.custom_field_issues {
            items.push(AuditListItem {
                entry_id: c.entry.id.clone(),
                badge: "FIELD".to_string(),
                detail: format!("{} [{}] — {}", c.entry.title, c.field_name, c.reason),
                severity: 1,
            });
        }
        self.audit_report = Some(report);
        self.audit_items = items;
        if self.audit_selected >= self.audit_items.len() {
            self.audit_selected = 0;
        }
    }

    pub fn current_entry(&self) -> Option<&Entry> {
        let session = self.session.as_ref()?;
        let &idx = self.filtered.get(self.selected)?;
        session.data.entries.get(idx)
    }

    pub fn copy_secret_value(&mut self, label: &str, secret: &str) {
        match clipboard::copy_secret(secret) {
            Ok(hash) => {
                let ttl = self.cfg.clipboard_ttl_secs;
                if ttl > 0 {
                    self.clipboard_timer = Some(ClipboardTimer {
                        label: label.to_string(),
                        hash,
                        expires_at: Instant::now() + Duration::from_secs(ttl),
                    });
                    self.set_toast(format!("Copied {label} — clears in {ttl}s"), false);
                } else {
                    self.clipboard_timer = None;
                    self.set_toast(format!("Copied {label} (auto-clear disabled)"), false);
                }
            }
            Err(e) => self.set_toast(format!("Clipboard failed: {e}"), true),
        }
    }

    pub fn copy_plain_value(&mut self, label: &str, value: &str) {
        match clipboard::copy_plain(value) {
            Ok(()) => self.set_toast(format!("Copied {label}"), false),
            Err(e) => self.set_toast(format!("Clipboard failed: {e}"), true),
        }
    }

    pub fn lock_vault(&mut self, reason: Option<&str>) {
        if let Some(mut s) = self.session.take() {
            s.lock();
        }
        self.filtered.clear();
        self.audit_report = None;
        self.audit_items.clear();
        self.reveal_secret = false;
        self.search_query.clear();
        self.search_focused = false;
        self.unlock_input = Zeroizing::new(String::new());
        self.unlock_error = reason.map(|r| r.to_string());
        self.screen = Screen::Unlock;
    }

    pub fn on_tick(&mut self) {
        let now = Instant::now();

        // Clear expired toast
        if let Some(toast) = &self.toast {
            if now >= toast.expires_at {
                self.toast = None;
            }
        }

        // Clear expired clipboard
        if let Some(timer) = &self.clipboard_timer {
            if now >= timer.expires_at {
                let hash = timer.hash;
                let label = timer.label.clone();
                self.clipboard_timer = None;
                match clipboard::clear_if_matches(&hash) {
                    Ok(true) => {
                        self.set_toast(format!("Clipboard cleared ({label} expired)"), false)
                    }
                    Ok(false) => {
                        self.set_toast("Clipboard changed externally — skipped clear", false)
                    }
                    Err(_) => {}
                }
            }
        }

        // Auto-lock idle vault
        if self.session.is_some() && self.cfg.auto_lock_secs > 0 {
            let idle = now.saturating_duration_since(self.last_activity);
            if idle >= Duration::from_secs(self.cfg.auto_lock_secs) {
                self.lock_vault(Some("Vault auto-locked due to inactivity."));
            }
        }
    }

    pub fn auto_lock_remaining(&self) -> Option<Duration> {
        if self.session.is_none() || self.cfg.auto_lock_secs == 0 {
            return None;
        }
        let max = Duration::from_secs(self.cfg.auto_lock_secs);
        let elapsed = Instant::now().saturating_duration_since(self.last_activity);
        Some(max.saturating_sub(elapsed))
    }

    pub fn clipboard_remaining_secs(&self) -> Option<u64> {
        let timer = self.clipboard_timer.as_ref()?;
        let now = Instant::now();
        if now >= timer.expires_at {
            return Some(0);
        }
        Some((timer.expires_at - now).as_secs() + 1)
    }

    fn regenerate_preview(&mut self) {
        let val = if self.gen_modal.passphrase_mode {
            generate_passphrase(
                self.gen_modal.config.passphrase_words,
                &self.gen_modal.config.passphrase_separator,
            )
        } else {
            generate_password(&self.gen_modal.config)
        };
        match val {
            Ok(v) => self.gen_modal.preview = v,
            Err(e) => self.set_toast(e.to_string(), true),
        }
    }

    fn open_settings(&mut self) {
        self.settings_modal = SettingsModalState {
            clipboard_ttl: self.cfg.clipboard_ttl_secs.to_string(),
            auto_lock: self.cfg.auto_lock_secs.to_string(),
            gen_length: self.cfg.generator.length.to_string(),
            max_age_days: self.cfg.audit.max_password_age_days.to_string(),
            min_entropy: format!("{:.0}", self.cfg.audit.min_entropy_bits),
            backup_on_save: self.cfg.backup_on_save,
            active_field: 0,
            error: None,
        };
        self.screen = Screen::Settings;
    }

    fn open_export(&mut self) {
        self.export_modal = ExportModalState {
            format: ExportFormat::Hush,
            path: "hush-backup.hush".to_string(),
            password: String::new(),
            active_field: 0,
            error: None,
        };
        self.screen = Screen::Export;
    }

    fn open_import(&mut self) {
        self.import_modal = ImportModalState {
            path: String::new(),
            password: String::new(),
            conflict: ConflictMode::Skip,
            active_field: 0,
            error: None,
        };
        self.screen = Screen::Import;
    }

    fn jump_to_entry_id(&mut self, id: &str) {
        self.search_query.clear();
        self.favorites_only = false;
        self.refresh_filtered();
        if let Some(session) = &self.session {
            if let Some(pos) = self
                .filtered
                .iter()
                .position(|&idx| session.data.entries[idx].id == id)
            {
                self.selected = pos;
            }
        }
        self.screen = Screen::Main;
    }

    fn handle_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        self.last_activity = Instant::now();

        // Global Ctrl+C cleanly quits (and hands off clipboard timer if active)
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        match self.screen {
            Screen::Unlock => self.handle_unlock_key(key),
            Screen::Main => self.handle_main_key(key),
            Screen::EntryForm => self.handle_form_key(key),
            Screen::Generator => self.handle_generator_key(key),
            Screen::Audit => self.handle_audit_key(key),
            Screen::Export => self.handle_export_key(key),
            Screen::Import => self.handle_import_key(key),
            Screen::Settings => self.handle_settings_key(key),
            Screen::ConfirmDelete => self.handle_delete_key(key),
            Screen::Help => {
                if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?') | KeyCode::Enter
                ) {
                    self.screen = Screen::Main;
                }
            }
        }
    }

    fn handle_unlock_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.should_quit = true,
            KeyCode::Backspace => {
                self.unlock_input.pop();
            }
            KeyCode::Enter => {
                let pw = self.unlock_input.clone();
                self.unlock_input = Zeroizing::new(String::new());
                match VaultSession::open(
                    self.vault_path.clone(),
                    pw.as_bytes(),
                    self.cfg.backup_on_save,
                ) {
                    Ok(session) => {
                        self.session = Some(session);
                        self.unlock_error = None;
                        self.unlock_attempts = 0;
                        self.screen = Screen::Main;
                        self.refresh_filtered();
                        self.refresh_audit();
                    }
                    Err(e) => {
                        self.unlock_attempts += 1;
                        self.unlock_error = Some(format!("{e} (attempt {})", self.unlock_attempts));
                    }
                }
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.unlock_input.push(c);
            }
            _ => {}
        }
    }

    fn handle_main_key(&mut self, key: KeyEvent) {
        if self.search_focused {
            match key.code {
                KeyCode::Esc => {
                    self.search_focused = false;
                }
                KeyCode::Enter => {
                    self.search_focused = false;
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.refresh_filtered();
                }
                KeyCode::Down => {
                    self.move_selection(1);
                }
                KeyCode::Up => {
                    self.move_selection(-1);
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.search_query.push(c);
                    self.refresh_filtered();
                }
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Esc => {
                if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.refresh_filtered();
                } else if self.reveal_secret {
                    self.reveal_secret = false;
                }
            }
            KeyCode::Char('/') => {
                self.search_focused = true;
            }
            KeyCode::Char('j') | KeyCode::Down => self.move_selection(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_selection(-1),
            KeyCode::Char('J') => {
                if let Some(entry) = self.current_entry() {
                    if !entry.custom_fields.is_empty() {
                        let next = match self.selected_custom_field {
                            None => 0,
                            Some(i) => (i + 1) % entry.custom_fields.len(),
                        };
                        self.selected_custom_field = Some(next);
                    }
                }
            }
            KeyCode::Char('K') => {
                if let Some(entry) = self.current_entry() {
                    if !entry.custom_fields.is_empty() {
                        let len = entry.custom_fields.len();
                        let prev = match self.selected_custom_field {
                            None => len - 1,
                            Some(i) => (i + len - 1) % len,
                        };
                        self.selected_custom_field = Some(prev);
                    }
                }
            }
            KeyCode::Enter | KeyCode::Char('y') => {
                if let Some(entry) = self.current_entry().cloned() {
                    if let Some(cf_idx) = self.selected_custom_field {
                        if let Some(cf) = entry.custom_fields.get(cf_idx) {
                            if cf.kind.is_secret() {
                                self.copy_secret_value(
                                    &format!("{}.{}", entry.title, cf.name),
                                    &cf.value,
                                );
                            } else {
                                self.copy_plain_value(&cf.name, &cf.value);
                            }
                            return;
                        }
                    }
                    self.copy_secret_value(&format!("{} password", entry.title), &entry.password);
                }
            }
            KeyCode::Char('u') => {
                if let Some(entry) = self.current_entry().cloned() {
                    self.copy_plain_value("username", &entry.username);
                }
            }
            KeyCode::Char('o') => {
                if let Some(entry) = self.current_entry().cloned() {
                    if !entry.url.is_empty() {
                        self.copy_plain_value("URL", &entry.url);
                    }
                }
            }
            KeyCode::Char('p') => {
                self.reveal_secret = !self.reveal_secret;
            }
            KeyCode::Char('x') => {
                self.clipboard_timer = None;
                match clipboard::clear_now() {
                    Ok(()) => self.set_toast("Clipboard cleared", false),
                    Err(e) => self.set_toast(format!("Clear failed: {e}"), true),
                }
            }
            KeyCode::Char('F') => {
                self.favorites_only = !self.favorites_only;
                self.refresh_filtered();
                self.set_toast(
                    if self.favorites_only {
                        "Showing favorites only"
                    } else {
                        "Showing all entries"
                    },
                    false,
                );
            }
            KeyCode::Char('f') => {
                if let Some(&idx) = self.filtered.get(self.selected) {
                    if let Some(session) = &mut self.session {
                        session.data.entries[idx].favorite = !session.data.entries[idx].favorite;
                        session.data.entries[idx].touch();
                        session.data.touch();
                        let is_fav = session.data.entries[idx].favorite;
                        let save_res = session.save();
                        if let Err(e) = save_res {
                            self.set_toast(format!("Save failed: {e}"), true);
                        } else {
                            self.refresh_filtered();
                            self.set_toast(
                                if is_fav {
                                    "Marked favorite"
                                } else {
                                    "Removed favorite"
                                },
                                false,
                            );
                        }
                    }
                }
            }
            KeyCode::Char('a') => {
                self.form = EntryFormState::new_empty();
                self.screen = Screen::EntryForm;
            }
            KeyCode::Char('e') => {
                if let Some(entry) = self.current_entry().cloned() {
                    self.form = EntryFormState::from_entry(&entry);
                    self.screen = Screen::EntryForm;
                }
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if self.current_entry().is_some() {
                    self.screen = Screen::ConfirmDelete;
                }
            }
            KeyCode::Char('g') => {
                self.gen_modal.config = self.cfg.generator.clone();
                self.regenerate_preview();
                self.screen = Screen::Generator;
            }
            KeyCode::Char('A') => {
                self.refresh_audit();
                self.screen = Screen::Audit;
            }
            KeyCode::Char('E') => self.open_export(),
            KeyCode::Char('I') => self.open_import(),
            KeyCode::Char('S') => self.open_settings(),
            KeyCode::Char('L') => self.lock_vault(Some("Vault locked.")),
            KeyCode::Char('?') => self.screen = Screen::Help,
            KeyCode::Char(d @ '1'..='9') => {
                let cf_idx = (d as usize) - ('1' as usize);
                if let Some(entry) = self.current_entry().cloned() {
                    if let Some(cf) = entry.custom_fields.get(cf_idx) {
                        if cf.kind.is_secret() {
                            self.copy_secret_value(
                                &format!("{}.{}", entry.title, cf.name),
                                &cf.value,
                            );
                        } else {
                            self.copy_plain_value(&cf.name, &cf.value);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn move_selection(&mut self, delta: isize) {
        if self.filtered.is_empty() {
            return;
        }
        let len = self.filtered.len() as isize;
        self.selected = (self.selected as isize + delta).rem_euclid(len) as usize;
        self.reveal_secret = false;
        self.selected_custom_field = None;
    }

    fn handle_form_key(&mut self, key: KeyEvent) {
        // Inline custom-field sub-editor
        if self.form.cf_adding {
            match key.code {
                KeyCode::Esc => {
                    self.form.cf_adding = false;
                    self.form.cf_name.clear();
                    self.form.cf_value.clear();
                }
                KeyCode::Tab => {
                    self.form.cf_step = (self.form.cf_step + 1) % 3;
                }
                KeyCode::Enter => {
                    if self.form.cf_step < 2 {
                        self.form.cf_step += 1;
                    } else if !self.form.cf_name.trim().is_empty() {
                        let cf = CustomField::new(
                            self.form.cf_name.trim(),
                            self.form.cf_value.clone(),
                            self.form.cf_kind,
                        );
                        self.form.custom_fields.push(cf);
                        self.form.selected_cf = self.form.custom_fields.len().saturating_sub(1);
                        self.form.cf_adding = false;
                        self.form.cf_name.clear();
                        self.form.cf_value.clear();
                    }
                }
                KeyCode::Backspace => match self.form.cf_step {
                    0 => {
                        self.form.cf_name.pop();
                    }
                    1 => {
                        self.form.cf_value.pop();
                    }
                    _ => {}
                },
                KeyCode::Char(' ') if self.form.cf_step == 2 => {
                    self.form.cf_kind = self.form.cf_kind.next();
                }
                KeyCode::Left | KeyCode::Right if self.form.cf_step == 2 => {
                    self.form.cf_kind = self.form.cf_kind.next();
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    match self.form.cf_step {
                        0 => self.form.cf_name.push(c),
                        1 => self.form.cf_value.push(c),
                        2 => self.form.cf_kind = self.form.cf_kind.next(),
                        _ => {}
                    }
                }
                _ => {}
            }
            return;
        }

        // Ctrl+S saves anytime from the form
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('s') {
            self.save_form();
            return;
        }
        // Ctrl+G generates a password directly into the password field
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('g') {
            if let Ok(pw) = generate_password(&self.cfg.generator) {
                self.form.password = pw;
                self.form.reveal_password = true;
            }
            return;
        }
        // Ctrl+P toggles password reveal inside form
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('p') {
            self.form.reveal_password = !self.form.reveal_password;
            return;
        }

        match key.code {
            KeyCode::Esc => {
                self.screen = Screen::Main;
            }
            KeyCode::Tab | KeyCode::Down => {
                self.form.active = self.form.active.next();
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.form.active = self.form.active.prev();
            }
            KeyCode::Enter => {
                if self.form.active == FormField::SaveButton {
                    self.save_form();
                } else if self.form.active == FormField::Notes {
                    self.form.notes.push('\n');
                } else if self.form.active == FormField::CustomFields {
                    self.form.cf_adding = true;
                    self.form.cf_step = 0;
                    self.form.cf_name.clear();
                    self.form.cf_value.clear();
                    self.form.cf_kind = FieldKind::Secret;
                } else if self.form.active == FormField::Favorite {
                    self.form.favorite = !self.form.favorite;
                } else {
                    self.form.active = self.form.active.next();
                }
            }
            KeyCode::Backspace => match self.form.active {
                FormField::Title => {
                    self.form.title.pop();
                }
                FormField::Username => {
                    self.form.username.pop();
                }
                FormField::Password => {
                    self.form.password.pop();
                }
                FormField::Url => {
                    self.form.url.pop();
                }
                FormField::Tags => {
                    self.form.tags.pop();
                }
                FormField::Notes => {
                    self.form.notes.pop();
                }
                _ => {}
            },
            KeyCode::Char(' ') if self.form.active == FormField::Favorite => {
                self.form.favorite = !self.form.favorite;
            }
            KeyCode::Char('a') if self.form.active == FormField::CustomFields => {
                self.form.cf_adding = true;
                self.form.cf_step = 0;
                self.form.cf_name.clear();
                self.form.cf_value.clear();
                self.form.cf_kind = FieldKind::Secret;
            }
            KeyCode::Char('d') | KeyCode::Delete if self.form.active == FormField::CustomFields => {
                if !self.form.custom_fields.is_empty() {
                    self.form.custom_fields.remove(self.form.selected_cf);
                    if self.form.selected_cf >= self.form.custom_fields.len() {
                        self.form.selected_cf = self.form.custom_fields.len().saturating_sub(1);
                    }
                }
            }
            KeyCode::Char('t') if self.form.active == FormField::CustomFields => {
                if let Some(cf) = self.form.custom_fields.get_mut(self.form.selected_cf) {
                    cf.kind = cf.kind.next();
                }
            }
            KeyCode::Char('j') | KeyCode::Right if self.form.active == FormField::CustomFields => {
                if !self.form.custom_fields.is_empty() {
                    self.form.selected_cf =
                        (self.form.selected_cf + 1) % self.form.custom_fields.len();
                }
            }
            KeyCode::Char('k') | KeyCode::Left if self.form.active == FormField::CustomFields => {
                if !self.form.custom_fields.is_empty() {
                    let len = self.form.custom_fields.len();
                    self.form.selected_cf = (self.form.selected_cf + len - 1) % len;
                }
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                match self.form.active {
                    FormField::Title => self.form.title.push(c),
                    FormField::Username => self.form.username.push(c),
                    FormField::Password => self.form.password.push(c),
                    FormField::Url => self.form.url.push(c),
                    FormField::Tags => self.form.tags.push(c),
                    FormField::Notes => self.form.notes.push(c),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn save_form(&mut self) {
        let title = self.form.title.trim().to_string();
        if title.is_empty() {
            self.form.error = Some("Title is required.".to_string());
            return;
        }
        let tags = parse_tags(&self.form.tags);

        let saved_id = if let Some(session) = &mut self.session {
            if let Some(edit_id) = &self.form.editing_id {
                if let Some(entry) = session.data.entries.iter_mut().find(|e| &e.id == edit_id) {
                    entry.title = title.clone();
                    entry.username = self.form.username.clone();
                    entry.set_password(self.form.password.clone());
                    entry.url = self.form.url.clone();
                    entry.tags = tags;
                    entry.favorite = self.form.favorite;
                    entry.notes = self.form.notes.clone();
                    entry.custom_fields = self.form.custom_fields.clone();
                    entry.touch();
                }
                session.data.touch();
                if let Err(e) = session.save() {
                    self.form.error = Some(format!("Save failed: {e}"));
                    return;
                }
                edit_id.clone()
            } else {
                let mut entry = Entry::new(
                    title.clone(),
                    self.form.username.clone(),
                    self.form.password.clone(),
                );
                entry.url = self.form.url.clone();
                entry.tags = tags;
                entry.favorite = self.form.favorite;
                entry.notes = self.form.notes.clone();
                entry.custom_fields = self.form.custom_fields.clone();
                let id = entry.id.clone();
                session.data.entries.push(entry);
                session.data.touch();
                if let Err(e) = session.save() {
                    self.form.error = Some(format!("Save failed: {e}"));
                    return;
                }
                id
            }
        } else {
            return;
        };

        self.refresh_audit();
        self.jump_to_entry_id(&saved_id);
        self.set_toast(format!("Saved '{title}'"), false);
    }

    fn handle_generator_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::Main,
            KeyCode::Tab | KeyCode::Char('m') => {
                self.gen_modal.passphrase_mode = !self.gen_modal.passphrase_mode;
                self.regenerate_preview();
            }
            KeyCode::Char('r') | KeyCode::Char(' ') => {
                self.regenerate_preview();
            }
            KeyCode::Char('+') | KeyCode::Char('=') | KeyCode::Right | KeyCode::Up => {
                if self.gen_modal.passphrase_mode {
                    self.gen_modal.config.passphrase_words =
                        (self.gen_modal.config.passphrase_words + 1).min(16);
                } else {
                    self.gen_modal.config.length = (self.gen_modal.config.length + 1).min(128);
                }
                self.regenerate_preview();
            }
            KeyCode::Char('-') | KeyCode::Left | KeyCode::Down => {
                if self.gen_modal.passphrase_mode {
                    self.gen_modal.config.passphrase_words = self
                        .gen_modal
                        .config
                        .passphrase_words
                        .saturating_sub(1)
                        .max(3);
                } else {
                    self.gen_modal.config.length =
                        self.gen_modal.config.length.saturating_sub(1).max(8);
                }
                self.regenerate_preview();
            }
            KeyCode::Char('u') if !self.gen_modal.passphrase_mode => {
                self.gen_modal.config.uppercase = !self.gen_modal.config.uppercase;
                self.regenerate_preview();
            }
            KeyCode::Char('l') if !self.gen_modal.passphrase_mode => {
                self.gen_modal.config.lowercase = !self.gen_modal.config.lowercase;
                self.regenerate_preview();
            }
            KeyCode::Char('d') if !self.gen_modal.passphrase_mode => {
                self.gen_modal.config.digits = !self.gen_modal.config.digits;
                self.regenerate_preview();
            }
            KeyCode::Char('s') if !self.gen_modal.passphrase_mode => {
                self.gen_modal.config.symbols = !self.gen_modal.config.symbols;
                self.regenerate_preview();
            }
            KeyCode::Char('a') if !self.gen_modal.passphrase_mode => {
                self.gen_modal.config.avoid_ambiguous = !self.gen_modal.config.avoid_ambiguous;
                self.regenerate_preview();
            }
            KeyCode::Enter | KeyCode::Char('c') | KeyCode::Char('y') => {
                let val = self.gen_modal.preview.clone();
                self.copy_secret_value("generated password", &val);
            }
            _ => {}
        }
    }

    fn handle_audit_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('A') => {
                self.screen = Screen::Main;
            }
            KeyCode::Char('j') | KeyCode::Down => {
                if !self.audit_items.is_empty() {
                    self.audit_selected = (self.audit_selected + 1) % self.audit_items.len();
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                if !self.audit_items.is_empty() {
                    let len = self.audit_items.len();
                    self.audit_selected = (self.audit_selected + len - 1) % len;
                }
            }
            KeyCode::Enter => {
                if let Some(item) = self.audit_items.get(self.audit_selected).cloned() {
                    self.jump_to_entry_id(&item.entry_id);
                }
            }
            KeyCode::Char('r') => self.refresh_audit(),
            _ => {}
        }
    }

    fn handle_export_key(&mut self, key: KeyEvent) {
        let max_fields = if self.export_modal.format == ExportFormat::Hush {
            3
        } else {
            2
        };
        match key.code {
            KeyCode::Esc => self.screen = Screen::Main,
            KeyCode::Tab | KeyCode::Down => {
                self.export_modal.active_field = (self.export_modal.active_field + 1) % max_fields;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.export_modal.active_field =
                    (self.export_modal.active_field + max_fields - 1) % max_fields;
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
                if self.export_modal.active_field == 0 =>
            {
                self.export_modal.format = match (self.export_modal.format, key.code) {
                    (ExportFormat::Hush, KeyCode::Left) => ExportFormat::Csv,
                    (ExportFormat::Hush, _) => ExportFormat::Json,
                    (ExportFormat::Json, KeyCode::Left) => ExportFormat::Hush,
                    (ExportFormat::Json, _) => ExportFormat::Csv,
                    (ExportFormat::Csv, KeyCode::Left) => ExportFormat::Json,
                    (ExportFormat::Csv, _) => ExportFormat::Hush,
                };
                self.export_modal.path = match self.export_modal.format {
                    ExportFormat::Hush => "hush-backup.hush".to_string(),
                    ExportFormat::Json => "hush-export.json".to_string(),
                    ExportFormat::Csv => "hush-export.csv".to_string(),
                };
            }
            KeyCode::Backspace => match self.export_modal.active_field {
                1 => {
                    self.export_modal.path.pop();
                }
                2 => {
                    self.export_modal.password.pop();
                }
                _ => {}
            },
            KeyCode::Enter => {
                let path = PathBuf::from(self.export_modal.path.trim());
                if path.as_os_str().is_empty() {
                    self.export_modal.error = Some("Output path cannot be empty.".into());
                    return;
                }
                let pw = if self.export_modal.format == ExportFormat::Hush {
                    if self.export_modal.password.is_empty() {
                        self.export_modal.error = Some("Archive password is required.".into());
                        return;
                    }
                    Some(self.export_modal.password.as_bytes())
                } else {
                    None
                };
                if let Some(session) = &self.session {
                    match export_to_path(
                        &session.data,
                        &path,
                        self.export_modal.format,
                        pw,
                        self.cfg.kdf_params(),
                    ) {
                        Ok(()) => {
                            let count = session.data.entries.len();
                            self.export_modal.password.clear();
                            self.screen = Screen::Main;
                            let kind = match self.export_modal.format {
                                ExportFormat::Hush => "encrypted",
                                _ => "PLAINTEXT",
                            };
                            self.set_toast(
                                format!("Exported {count} entries ({kind}) to {}", path.display()),
                                false,
                            );
                        }
                        Err(e) => self.export_modal.error = Some(e.to_string()),
                    }
                }
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                match self.export_modal.active_field {
                    1 => self.export_modal.path.push(c),
                    2 => self.export_modal.password.push(c),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn handle_import_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::Main,
            KeyCode::Tab | KeyCode::Down => {
                self.import_modal.active_field = (self.import_modal.active_field + 1) % 3;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.import_modal.active_field = (self.import_modal.active_field + 2) % 3;
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
                if self.import_modal.active_field == 1 =>
            {
                self.import_modal.conflict = match self.import_modal.conflict {
                    ConflictMode::Skip => ConflictMode::Overwrite,
                    ConflictMode::Overwrite => ConflictMode::KeepBoth,
                    ConflictMode::KeepBoth => ConflictMode::Skip,
                };
            }
            KeyCode::Backspace => match self.import_modal.active_field {
                0 => {
                    self.import_modal.path.pop();
                }
                2 => {
                    self.import_modal.password.pop();
                }
                _ => {}
            },
            KeyCode::Enter => {
                let path = PathBuf::from(self.import_modal.path.trim());
                if !path.exists() {
                    self.import_modal.error = Some(format!("File not found: {}", path.display()));
                    return;
                }
                let encrypted = is_encrypted_file(&path).unwrap_or(false);
                let pw = if encrypted {
                    if self.import_modal.password.is_empty() {
                        self.import_modal.error =
                            Some("Password required for encrypted .hush file.".into());
                        return;
                    }
                    Some(self.import_modal.password.as_bytes())
                } else {
                    None
                };
                match read_entries_from_path(&path, ImportFormat::Auto, pw) {
                    Ok(incoming) => {
                        if let Some(session) = &mut self.session {
                            let summary = merge_entries(
                                &mut session.data,
                                incoming,
                                self.import_modal.conflict,
                            );
                            if summary.added > 0 || summary.overwritten > 0 {
                                if let Err(e) = session.save() {
                                    self.import_modal.error = Some(format!("Save failed: {e}"));
                                    return;
                                }
                            }
                            self.import_modal.password.clear();
                            self.refresh_filtered();
                            self.refresh_audit();
                            self.screen = Screen::Main;
                            self.set_toast(
                                format!(
                                    "Imported: +{} added, ~{} overwritten, {} skipped",
                                    summary.added, summary.overwritten, summary.skipped
                                ),
                                false,
                            );
                        }
                    }
                    Err(e) => self.import_modal.error = Some(e.to_string()),
                }
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                match self.import_modal.active_field {
                    0 => self.import_modal.path.push(c),
                    2 => self.import_modal.password.push(c),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn handle_settings_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::Main,
            KeyCode::Tab | KeyCode::Down => {
                self.settings_modal.active_field = (self.settings_modal.active_field + 1) % 6;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.settings_modal.active_field = (self.settings_modal.active_field + 5) % 6;
            }
            KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right
                if self.settings_modal.active_field == 5 =>
            {
                self.settings_modal.backup_on_save = !self.settings_modal.backup_on_save;
            }
            KeyCode::Backspace => match self.settings_modal.active_field {
                0 => {
                    self.settings_modal.clipboard_ttl.pop();
                }
                1 => {
                    self.settings_modal.auto_lock.pop();
                }
                2 => {
                    self.settings_modal.gen_length.pop();
                }
                3 => {
                    self.settings_modal.max_age_days.pop();
                }
                4 => {
                    self.settings_modal.min_entropy.pop();
                }
                _ => {}
            },
            KeyCode::Enter => {
                if let Err(msg) = self.apply_settings() {
                    self.settings_modal.error = Some(msg);
                } else {
                    self.refresh_audit();
                    self.screen = Screen::Main;
                    self.set_toast("Settings saved", false);
                }
            }
            KeyCode::Char(c) if c.is_ascii_digit() || c == '.' => {
                match self.settings_modal.active_field {
                    0 => self.settings_modal.clipboard_ttl.push(c),
                    1 => self.settings_modal.auto_lock.push(c),
                    2 => self.settings_modal.gen_length.push(c),
                    3 => self.settings_modal.max_age_days.push(c),
                    4 => self.settings_modal.min_entropy.push(c),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn apply_settings(&mut self) -> std::result::Result<(), String> {
        let ttl: u64 = self
            .settings_modal
            .clipboard_ttl
            .parse()
            .map_err(|_| "Clipboard TTL must be a non-negative integer.".to_string())?;
        let lock: u64 = self
            .settings_modal
            .auto_lock
            .parse()
            .map_err(|_| "Auto-lock TTL must be a non-negative integer.".to_string())?;
        let gen_len: usize = self
            .settings_modal
            .gen_length
            .parse()
            .map_err(|_| "Generator length must be an integer (4..=256).".to_string())?;
        if !(4..=256).contains(&gen_len) {
            return Err("Generator length must be between 4 and 256.".to_string());
        }
        let max_age: i64 = self
            .settings_modal
            .max_age_days
            .parse()
            .map_err(|_| "Max password age must be an integer >= 1.".to_string())?;
        if max_age < 1 {
            return Err("Max password age must be >= 1 day.".to_string());
        }
        let min_ent: f64 = self
            .settings_modal
            .min_entropy
            .parse()
            .map_err(|_| "Min entropy must be a number (20..=256).".to_string())?;
        if !(20.0..=256.0).contains(&min_ent) {
            return Err("Min entropy must be between 20 and 256.".to_string());
        }

        self.cfg.clipboard_ttl_secs = ttl;
        self.cfg.auto_lock_secs = lock;
        self.cfg.generator.length = gen_len;
        self.cfg.audit.max_password_age_days = max_age;
        self.cfg.audit.min_entropy_bits = min_ent;
        self.cfg.backup_on_save = self.settings_modal.backup_on_save;
        if let Some(session) = &mut self.session {
            session.backup_on_save = self.cfg.backup_on_save;
        }
        self.cfg.save().map_err(|e| e.to_string())
    }

    fn handle_delete_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                if let Some(&idx) = self.filtered.get(self.selected) {
                    if let Some(session) = &mut self.session {
                        let mut removed = session.data.entries.remove(idx);
                        let title = removed.title.clone();
                        removed.wipe();
                        session.data.touch();
                        if let Err(e) = session.save() {
                            self.set_toast(format!("Save failed: {e}"), true);
                        } else {
                            self.refresh_filtered();
                            self.refresh_audit();
                            self.set_toast(format!("Deleted '{title}'"), false);
                        }
                    }
                }
                self.screen = Screen::Main;
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                self.screen = Screen::Main;
            }
            _ => {}
        }
    }
}

fn setup_terminal() -> Result<Terminal<CrosstermBackend<Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let terminal = Terminal::new(backend)?;
    Ok(terminal)
}

fn restore_terminal(terminal: &mut Terminal<CrosstermBackend<Stdout>>) {
    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
}

pub fn run_tui(cfg: &mut Config, vault_override: Option<&Path>) -> Result<()> {
    let vault_path = cfg.effective_vault_path(vault_override);
    let mut app = App::new(cfg.clone(), vault_path);

    // Guarantee clean terminal state on panic
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        default_hook(info);
    }));

    let mut terminal = setup_terminal()?;
    let res = run_event_loop(&mut terminal, &mut app);
    restore_terminal(&mut terminal);

    // Hand off any active clipboard expiry timer to detached helper so it still expires after quit
    if let Some(timer) = app.clipboard_timer.take() {
        let now = Instant::now();
        if timer.expires_at > now {
            let remaining = (timer.expires_at - now).as_secs().max(1);
            let _ = clipboard::spawn_clear_helper(&timer.hash, remaining);
        } else {
            let _ = clipboard::clear_if_matches(&timer.hash);
        }
    }

    // Explicitly lock & wipe vault from memory before exit
    app.lock_vault(None);
    *cfg = app.cfg;

    res
}

fn run_event_loop(terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &mut App) -> Result<()> {
    let tick_rate = Duration::from_millis(120);
    while !app.should_quit {
        app.on_tick();
        terminal.draw(|f| ui::render(f, app))?;

        if event::poll(tick_rate)? {
            if let Event::Key(key) = event::read()? {
                app.handle_key(key);
            }
        }
    }
    Ok(())
}
