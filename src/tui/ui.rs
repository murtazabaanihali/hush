use chrono::Utc;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::clipboard;
use crate::generator::{estimate_entropy_bits, strength_for_entropy, Strength};
use crate::model::Entry;
use crate::portability::{ConflictMode, ExportFormat};
use crate::tui::theme;
use crate::tui::{App, FormField, Screen};

pub fn render(f: &mut Frame, app: &App) {
    let area = f.area();
    if app.screen == Screen::Unlock {
        render_unlock(f, app, area);
        return;
    }

    render_main(f, app, area);

    match app.screen {
        Screen::EntryForm => render_entry_form(f, app, area),
        Screen::Generator => render_generator(f, app, area),
        Screen::Audit => render_audit(f, app, area),
        Screen::Export => render_export(f, app, area),
        Screen::Import => render_import(f, app, area),
        Screen::Settings => render_settings(f, app, area),
        Screen::ConfirmDelete => render_confirm_delete(f, app, area),
        Screen::Help => render_help(f, area),
        _ => {}
    }
}

fn render_unlock(f: &mut Frame, app: &App, area: Rect) {
    let popup = centered_rect(58, 14, area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::border_focused())
        .title(Span::styled(" hush ", theme::title_style()));
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Length(2),
            Constraint::Length(2),
        ])
        .split(inner);

    let subtitle = Paragraph::new(vec![
        Line::from(Span::styled(
            "Encrypted Terminal Vault",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!("Vault: {}", app.vault_path.display()),
            theme::muted(),
        )),
    ])
    .alignment(Alignment::Center);
    f.render_widget(subtitle, chunks[0]);

    let masked: String = "•".repeat(app.unlock_input.chars().count());
    let input_box = Paragraph::new(format!("{masked}▏"))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(theme::border_focused())
                .title(" Master Password "),
        )
        .style(Style::default().fg(Color::White));
    f.render_widget(input_box, chunks[2]);

    if let Some(err) = &app.unlock_error {
        let err_line = Paragraph::new(err.as_str())
            .style(theme::danger())
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: true });
        f.render_widget(err_line, chunks[3]);
    }

    let hint = Paragraph::new(vec![
        Line::from(vec![
            Span::styled("Enter", theme::key_hint()),
            Span::raw(" unlock   "),
            Span::styled("Esc", theme::key_hint()),
            Span::raw(" quit"),
        ]),
        Line::from(Span::styled(
            "made by Murtaza Baanihali · dhem.io",
            theme::muted(),
        )),
    ])
    .alignment(Alignment::Center);
    f.render_widget(hint, chunks[4]);
}

fn render_main(f: &mut Frame, app: &App, area: Rect) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(area);

    render_header(f, app, layout[0]);
    render_search_bar(f, app, layout[1]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
        .split(layout[2]);

    render_entry_list(f, app, body[0]);
    render_entry_detail(f, app, body[1]);
    render_footer(f, app, layout[3]);
}

fn render_header(f: &mut Frame, app: &App, area: Rect) {
    let total = app
        .session
        .as_ref()
        .map(|s| s.data.entries.len())
        .unwrap_or(0);
    let shown = app.filtered.len();
    let score = app.audit_report.as_ref().map(|r| r.score).unwrap_or(100);
    let score_col = theme::score_color(score);

    let mut left_spans = vec![
        Span::styled(
            " hush ",
            Style::default()
                .bg(theme::ACCENT)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(format!("{shown}/{total} entries"), theme::muted()),
    ];
    if app.favorites_only {
        left_spans.push(Span::raw("  "));
        left_spans.push(Span::styled(
            "★ favorites",
            Style::default().fg(theme::GOLD),
        ));
    }
    if clipboard::is_wayland_session() {
        left_spans.push(Span::raw("  "));
        left_spans.push(Span::styled("wayland", theme::muted()));
    }

    let mut right_spans = vec![
        Span::styled("health ", theme::muted()),
        Span::styled(
            format!("{score}/100"),
            Style::default().fg(score_col).add_modifier(Modifier::BOLD),
        ),
    ];
    if let Some(rem) = app.auto_lock_remaining() {
        let secs = rem.as_secs();
        let mins = secs / 60;
        let s = secs % 60;
        right_spans.push(Span::raw("   "));
        right_spans.push(Span::styled(format!("lock {mins}:{s:02}"), theme::muted()));
    }

    let row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(10), Constraint::Length(28)])
        .split(area);

    f.render_widget(Paragraph::new(Line::from(left_spans)), row[0]);
    f.render_widget(
        Paragraph::new(Line::from(right_spans)).alignment(Alignment::Right),
        row[1],
    );
}

fn render_search_bar(f: &mut Frame, app: &App, area: Rect) {
    let border_style = if app.search_focused {
        theme::border_focused()
    } else {
        theme::border_normal()
    };
    let cursor = if app.search_focused { "▏" } else { "" };
    let text = if app.search_query.is_empty() && !app.search_focused {
        Line::from(Span::styled(
            "Press / to fuzzy filter by title, username, tag, URL, or note…",
            theme::muted(),
        ))
    } else {
        Line::from(vec![
            Span::styled("/ ", theme::key_hint()),
            Span::raw(format!("{}{cursor}", app.search_query)),
        ])
    };
    let bar = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title(" Filter "),
    );
    f.render_widget(bar, area);
}

fn render_entry_list(f: &mut Frame, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(if !app.search_focused {
            theme::border_focused()
        } else {
            theme::border_normal()
        })
        .title(" Entries ");

    let Some(session) = &app.session else {
        f.render_widget(block, area);
        return;
    };

    if app.filtered.is_empty() {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled("No entries match.", theme::muted())),
            Line::from(vec![
                Span::styled("Press ", theme::muted()),
                Span::styled("a", theme::key_hint()),
                Span::styled(" to add one.", theme::muted()),
            ]),
        ])
        .alignment(Alignment::Center)
        .block(block);
        f.render_widget(empty, area);
        return;
    }

    let items: Vec<ListItem> = app
        .filtered
        .iter()
        .map(|&idx| {
            let e = &session.data.entries[idx];
            let fav = if e.favorite {
                Span::styled("★ ", Style::default().fg(theme::GOLD))
            } else {
                Span::raw("  ")
            };
            let badge = entry_health_badge(app, e);
            let mut spans = vec![
                fav,
                Span::styled(
                    e.title.as_str(),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
            ];
            if let Some(b) = badge {
                spans.push(Span::raw(" "));
                spans.push(b);
            }
            let sub_line = if !e.username.is_empty() {
                format!("  {}", e.username)
            } else if !e.tags.is_empty() {
                format!("  #{}", e.tags.join(" #"))
            } else {
                String::new()
            };
            let mut lines = vec![Line::from(spans)];
            if !sub_line.is_empty() {
                lines.push(Line::from(Span::styled(sub_line, theme::muted())));
            }
            ListItem::new(lines)
        })
        .collect();

    let mut state = ListState::default();
    state.select(Some(app.selected));
    let list = List::new(items)
        .block(block)
        .highlight_style(theme::selected_row());
    f.render_stateful_widget(list, area, &mut state);
}

fn entry_health_badge(app: &App, e: &Entry) -> Option<Span<'static>> {
    let report = app.audit_report.as_ref()?;
    if report.empty.iter().any(|x| x.id == e.id) {
        return Some(Span::styled("[empty]", theme::danger()));
    }
    if report
        .reused
        .iter()
        .any(|g| g.entries.iter().any(|x| x.id == e.id))
    {
        return Some(Span::styled("[reused]", theme::danger()));
    }
    if report.weak.iter().any(|x| x.entry.id == e.id) {
        return Some(Span::styled("[weak]", theme::warn()));
    }
    if report.old.iter().any(|x| x.entry.id == e.id) {
        return Some(Span::styled("[old]", theme::warn()));
    }
    None
}

fn render_entry_detail(f: &mut Frame, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::border_normal())
        .title(" Details ");
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some(entry) = app.current_entry() else {
        let msg = Paragraph::new("Select an entry to inspect or copy.")
            .style(theme::muted())
            .alignment(Alignment::Center);
        f.render_widget(msg, inner);
        return;
    };

    let mut lines: Vec<Line> = Vec::new();

    // Title row
    let mut title_spans = vec![Span::styled(
        entry.title.clone(),
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )];
    if entry.favorite {
        title_spans.push(Span::styled("  ★", Style::default().fg(theme::GOLD)));
    }
    title_spans.push(Span::styled(
        format!("  [{}]", entry.short_id()),
        theme::muted(),
    ));
    lines.push(Line::from(title_spans));
    lines.push(Line::from(""));

    // Username
    lines.push(Line::from(vec![
        Span::styled("Username   ", theme::label()),
        Span::raw(if entry.username.is_empty() {
            "—"
        } else {
            entry.username.as_str()
        }),
        Span::styled("   [u] copy", theme::muted()),
    ]));

    // Password + strength
    let pw_display = if entry.password.is_empty() {
        "(empty)".to_string()
    } else if app.reveal_secret {
        entry.password.clone()
    } else {
        "•".repeat(entry.password.chars().count().clamp(8, 24))
    };
    let entropy = estimate_entropy_bits(&entry.password);
    let strength = strength_for_entropy(entropy);
    let strength_style = match strength {
        Strength::VeryWeak | Strength::Weak => theme::danger(),
        Strength::Fair => theme::warn(),
        Strength::Strong | Strength::Excellent => theme::ok(),
    };
    lines.push(Line::from(vec![
        Span::styled("Password   ", theme::label()),
        Span::styled(
            pw_display,
            if app.reveal_secret {
                Style::default().fg(Color::White)
            } else {
                theme::muted()
            },
        ),
        Span::styled("   [Enter] copy  [p] peek", theme::muted()),
    ]));
    lines.push(Line::from(vec![
        Span::styled("Strength   ", theme::label()),
        Span::styled(
            format!("{} (~{:.0} bits)", strength.label(), entropy),
            strength_style,
        ),
    ]));

    // URL
    if !entry.url.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("URL        ", theme::label()),
            Span::styled(entry.url.as_str(), Style::default().fg(theme::ACCENT_SOFT)),
            Span::styled("   [o] copy", theme::muted()),
        ]));
    }

    // Tags
    if !entry.tags.is_empty() {
        let mut tag_spans = vec![Span::styled("Tags       ", theme::label())];
        for t in &entry.tags {
            tag_spans.push(Span::styled(
                format!(" #{t} "),
                Style::default().bg(theme::BADGE_BG).fg(theme::ACCENT_SOFT),
            ));
            tag_spans.push(Span::raw(" "));
        }
        lines.push(Line::from(tag_spans));
    }

    // Custom fields
    if !entry.custom_fields.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("Custom Fields", theme::title_style()),
            Span::styled("   (1-9 or J/K + Enter to copy)", theme::muted()),
        ]));
        for (i, cf) in entry.custom_fields.iter().enumerate() {
            let selected = app.selected_custom_field == Some(i);
            let marker = if selected { "▸ " } else { "  " };
            let val = if cf.kind.is_secret() && !app.reveal_secret {
                "••••••••••••".to_string()
            } else {
                cf.value.clone()
            };
            let idx_hint = if i < 9 {
                format!("[{}] ", i + 1)
            } else {
                String::new()
            };
            let style = if selected {
                theme::selected_row()
            } else {
                Style::default()
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{marker}{idx_hint}{}", cf.name),
                    style.add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!(" ({}) ", cf.kind.as_str()), theme::muted()),
                Span::styled(val, style),
            ]));
        }
    }

    // Notes
    if !entry.notes.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("Notes", theme::title_style())));
        for note_line in entry.notes.lines() {
            lines.push(Line::from(format!("  {note_line}")));
        }
    }

    // Timestamps
    lines.push(Line::from(""));
    let pw_age_days = (Utc::now() - entry.password_updated_at).num_days();
    lines.push(Line::from(Span::styled(
        format!(
            "Password age: {pw_age_days}d   |   Updated: {}   |   Created: {}",
            entry.updated_at.format("%Y-%m-%d"),
            entry.created_at.format("%Y-%m-%d")
        ),
        theme::muted(),
    )));

    let p = Paragraph::new(lines).wrap(Wrap { trim: false });
    f.render_widget(p, inner);
}

fn render_footer(f: &mut Frame, app: &App, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(area);

    // Top footer line: clipboard countdown or toast
    if let Some(secs) = app.clipboard_remaining_secs() {
        let label = app
            .clipboard_timer
            .as_ref()
            .map(|t| t.label.as_str())
            .unwrap_or("secret");
        let line = Line::from(vec![
            Span::styled(
                format!(" ● Clipboard holds {label} — clears in {secs}s "),
                theme::warn(),
            ),
            Span::styled("[x] clear now", theme::key_hint()),
        ]);
        f.render_widget(Paragraph::new(line), rows[0]);
    } else if let Some(toast) = &app.toast {
        let style = if toast.is_error {
            theme::danger()
        } else {
            theme::ok()
        };
        f.render_widget(
            Paragraph::new(Span::styled(format!(" {}", toast.message), style)),
            rows[0],
        );
    }

    // Bottom footer line: crisp key hints
    let hints = Line::from(vec![
        Span::styled(" a", theme::key_hint()),
        Span::raw(" add  "),
        Span::styled("e", theme::key_hint()),
        Span::raw(" edit  "),
        Span::styled("d", theme::key_hint()),
        Span::raw(" del  "),
        Span::styled("y", theme::key_hint()),
        Span::raw(" copy  "),
        Span::styled("g", theme::key_hint()),
        Span::raw(" gen  "),
        Span::styled("A", theme::key_hint()),
        Span::raw(" audit  "),
        Span::styled("I/E", theme::key_hint()),
        Span::raw(" imp/exp  "),
        Span::styled("S", theme::key_hint()),
        Span::raw(" settings  "),
        Span::styled("L", theme::key_hint()),
        Span::raw(" lock  "),
        Span::styled("?", theme::key_hint()),
        Span::raw(" help  "),
        Span::styled("q", theme::key_hint()),
        Span::raw(" quit"),
    ]);
    f.render_widget(Paragraph::new(hints), rows[1]);
}

fn render_entry_form(f: &mut Frame, app: &App, area: Rect) {
    let popup = centered_rect(76, 26, area);
    f.render_widget(Clear, popup);

    let title = if app.form.editing_id.is_some() {
        " Edit Entry (Ctrl+S save · Ctrl+G gen password · Esc cancel) "
    } else {
        " New Entry (Ctrl+S save · Ctrl+G gen password · Esc cancel) "
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::border_focused())
        .title(Span::styled(title, theme::title_style()));
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(1), // Title
            Constraint::Length(1), // Username
            Constraint::Length(1), // Password
            Constraint::Length(1), // URL
            Constraint::Length(1), // Tags
            Constraint::Length(1), // Favorite
            Constraint::Length(1), // blank
            Constraint::Length(4), // Notes
            Constraint::Length(6), // Custom fields
            Constraint::Length(1), // error
            Constraint::Length(1), // Save
        ])
        .split(inner);

    let form_row = |label: &str, value: &str, active: bool| -> Line {
        let lstyle = if active {
            theme::key_hint()
        } else {
            theme::label()
        };
        let vtext = if active {
            format!("{value}▏")
        } else {
            value.to_string()
        };
        let vstyle = if active {
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::UNDERLINED)
        } else {
            Style::default()
        };
        Line::from(vec![
            Span::styled(format!("{label:<12}"), lstyle),
            Span::styled(vtext, vstyle),
        ])
    };

    f.render_widget(
        Paragraph::new(form_row(
            "Title *",
            &app.form.title,
            app.form.active == FormField::Title,
        )),
        chunks[0],
    );
    f.render_widget(
        Paragraph::new(form_row(
            "Username",
            &app.form.username,
            app.form.active == FormField::Username,
        )),
        chunks[1],
    );

    let pw_disp = if app.form.reveal_password {
        app.form.password.clone()
    } else {
        "•".repeat(app.form.password.chars().count())
    };
    f.render_widget(
        Paragraph::new(form_row(
            "Password",
            &pw_disp,
            app.form.active == FormField::Password,
        )),
        chunks[2],
    );
    f.render_widget(
        Paragraph::new(form_row(
            "URL",
            &app.form.url,
            app.form.active == FormField::Url,
        )),
        chunks[3],
    );
    f.render_widget(
        Paragraph::new(form_row(
            "Tags (,)",
            &app.form.tags,
            app.form.active == FormField::Tags,
        )),
        chunks[4],
    );

    let fav_val = if app.form.favorite {
        "[x] Favorite"
    } else {
        "[ ] Favorite"
    };
    f.render_widget(
        Paragraph::new(form_row(
            "Favorite",
            fav_val,
            app.form.active == FormField::Favorite,
        )),
        chunks[5],
    );

    let notes_block = Block::default()
        .borders(Borders::ALL)
        .border_style(if app.form.active == FormField::Notes {
            theme::border_focused()
        } else {
            theme::border_normal()
        })
        .title(" Notes ");
    f.render_widget(
        Paragraph::new(app.form.notes.as_str())
            .block(notes_block)
            .wrap(Wrap { trim: false }),
        chunks[7],
    );

    // Custom fields box
    let cf_border = if app.form.active == FormField::CustomFields || app.form.cf_adding {
        theme::border_focused()
    } else {
        theme::border_normal()
    };
    let mut cf_lines: Vec<Line> = Vec::new();
    if app.form.cf_adding {
        cf_lines.push(Line::from(vec![
            Span::styled(
                "Name: ",
                if app.form.cf_step == 0 {
                    theme::key_hint()
                } else {
                    theme::muted()
                },
            ),
            Span::raw(&app.form.cf_name),
            Span::raw("   "),
            Span::styled(
                "Value: ",
                if app.form.cf_step == 1 {
                    theme::key_hint()
                } else {
                    theme::muted()
                },
            ),
            Span::raw(&app.form.cf_value),
            Span::raw("   "),
            Span::styled(
                "Kind: ",
                if app.form.cf_step == 2 {
                    theme::key_hint()
                } else {
                    theme::muted()
                },
            ),
            Span::styled(
                app.form.cf_kind.as_str(),
                Style::default().fg(theme::ACCENT),
            ),
        ]));
        cf_lines.push(Line::from(Span::styled(
            "Tab next · Space cycle kind · Enter add · Esc cancel",
            theme::muted(),
        )));
    } else if app.form.custom_fields.is_empty() {
        cf_lines.push(Line::from(Span::styled(
            "No custom fields (API keys, SSH passphrases, recovery codes). Press 'a' or Enter to add.",
            theme::muted(),
        )));
    } else {
        for (i, cf) in app.form.custom_fields.iter().enumerate() {
            let sel = i == app.form.selected_cf && app.form.active == FormField::CustomFields;
            let val = if cf.kind.is_secret() {
                "••••••"
            } else {
                cf.value.as_str()
            };
            let st = if sel {
                theme::selected_row()
            } else {
                Style::default()
            };
            cf_lines.push(Line::from(vec![Span::styled(
                format!("{} ({}) = {val}", cf.name, cf.kind.as_str()),
                st,
            )]));
        }
    }
    let cf_block = Block::default()
        .borders(Borders::ALL)
        .border_style(cf_border)
        .title(" Custom Fields (a add · d del · t cycle kind) ");
    f.render_widget(Paragraph::new(cf_lines).block(cf_block), chunks[8]);

    if let Some(err) = &app.form.error {
        f.render_widget(
            Paragraph::new(err.as_str()).style(theme::danger()),
            chunks[9],
        );
    }

    let save_style = if app.form.active == FormField::SaveButton {
        Style::default()
            .bg(theme::ACCENT)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD)
    } else {
        theme::key_hint()
    };
    f.render_widget(
        Paragraph::new(Span::styled("  [ Save Entry (Ctrl+S) ]  ", save_style))
            .alignment(Alignment::Center),
        chunks[10],
    );
}

fn render_generator(f: &mut Frame, app: &App, area: Rect) {
    let popup = centered_rect(66, 15, area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::border_focused())
        .title(Span::styled(" Password Generator ", theme::title_style()));
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let gm = &app.gen_modal;
    let entropy = estimate_entropy_bits(&gm.preview);
    let strength = strength_for_entropy(entropy);
    let mode_label = if gm.passphrase_mode {
        "Diceware Passphrase"
    } else {
        "Random Characters"
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Mode: ", theme::label()),
            Span::styled(mode_label, theme::key_hint()),
            Span::styled("   [Tab] switch", theme::muted()),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            gm.preview.clone(),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("Strength: ", theme::label()),
            Span::styled(
                format!("{} (~{:.0} bits)", strength.label(), entropy),
                theme::ok(),
            ),
        ]),
        Line::from(""),
    ];

    if gm.passphrase_mode {
        lines.push(Line::from(vec![
            Span::styled("Words: ", theme::label()),
            Span::raw(format!("{}", gm.config.passphrase_words)),
            Span::styled("   [-/+] adjust", theme::muted()),
        ]));
    } else {
        let flag = |on: bool, name: &str, key: &str| -> Span<'static> {
            let mark = if on { "✓" } else { "✗" };
            let st = if on { theme::ok() } else { theme::muted() };
            Span::styled(format!("[{key}] {mark}{name}  "), st)
        };
        lines.push(Line::from(vec![
            Span::styled("Length: ", theme::label()),
            Span::raw(format!("{}", gm.config.length)),
            Span::styled("   [-/+] adjust", theme::muted()),
        ]));
        lines.push(Line::from(vec![
            flag(gm.config.uppercase, "A-Z", "u"),
            flag(gm.config.lowercase, "a-z", "l"),
            flag(gm.config.digits, "0-9", "d"),
            flag(gm.config.symbols, "sym", "s"),
            flag(gm.config.avoid_ambiguous, "no-ambig", "a"),
        ]));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("r", theme::key_hint()),
        Span::raw(" regenerate   "),
        Span::styled("Enter/c", theme::key_hint()),
        Span::raw(" copy   "),
        Span::styled("Esc", theme::key_hint()),
        Span::raw(" close"),
    ]));

    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_audit(f: &mut Frame, app: &App, area: Rect) {
    let popup = centered_rect(78, 22, area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::border_focused())
        .title(Span::styled(
            " Offline Password Health Audit ",
            theme::title_style(),
        ));
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(inner);

    if let Some(report) = &app.audit_report {
        let summary = vec![
            Line::from(vec![
                Span::styled("Vault Health Score: ", theme::label()),
                Span::styled(
                    format!("{}/100", report.score),
                    Style::default()
                        .fg(theme::score_color(report.score))
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "   ({} entries scanned locally)",
                    report.total_entries
                )),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("Empty: {}  ", report.empty.len()),
                    if report.empty.is_empty() {
                        theme::muted()
                    } else {
                        theme::danger()
                    },
                ),
                Span::styled(
                    format!("Reused groups: {}  ", report.reused.len()),
                    if report.reused.is_empty() {
                        theme::muted()
                    } else {
                        theme::danger()
                    },
                ),
                Span::styled(
                    format!("Weak: {}  ", report.weak.len()),
                    if report.weak.is_empty() {
                        theme::muted()
                    } else {
                        theme::warn()
                    },
                ),
                Span::styled(
                    format!("Old: {}  ", report.old.len()),
                    if report.old.is_empty() {
                        theme::muted()
                    } else {
                        theme::warn()
                    },
                ),
                Span::styled(
                    format!("Field issues: {}", report.custom_field_issues.len()),
                    if report.custom_field_issues.is_empty() {
                        theme::muted()
                    } else {
                        theme::warn()
                    },
                ),
            ]),
        ];
        f.render_widget(Paragraph::new(summary), chunks[0]);
    }

    if app.audit_items.is_empty() {
        f.render_widget(
            Paragraph::new("✓ No issues found — your vault is in great shape!")
                .style(theme::ok())
                .alignment(Alignment::Center),
            chunks[1],
        );
    } else {
        let items: Vec<ListItem> = app
            .audit_items
            .iter()
            .map(|it| {
                let bstyle = if it.severity >= 2 {
                    theme::danger()
                } else {
                    theme::warn()
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{:<11} ", it.badge), bstyle),
                    Span::raw(&it.detail),
                ]))
            })
            .collect();
        let mut state = ListState::default();
        state.select(Some(app.audit_selected));
        let list = List::new(items)
            .block(
                Block::default()
                    .borders(Borders::TOP)
                    .border_style(theme::border_normal()),
            )
            .highlight_style(theme::selected_row());
        f.render_stateful_widget(list, chunks[1], &mut state);
    }

    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Enter", theme::key_hint()),
            Span::raw(" jump to entry   "),
            Span::styled("r", theme::key_hint()),
            Span::raw(" refresh   "),
            Span::styled("Esc", theme::key_hint()),
            Span::raw(" close"),
        ]))
        .alignment(Alignment::Center),
        chunks[2],
    );
}

fn render_export(f: &mut Frame, app: &App, area: Rect) {
    let popup = centered_rect(64, 14, area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::border_focused())
        .title(Span::styled(" Export Vault ", theme::title_style()));
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let em = &app.export_modal;
    let fmt_str = match em.format {
        ExportFormat::Hush => "Encrypted (.hush — recommended)",
        ExportFormat::Json => "Plain JSON (UNENCRYPTED)",
        ExportFormat::Csv => "Plain CSV (UNENCRYPTED)",
    };

    let row = |label: &str, val: &str, active: bool| -> Line {
        let ls = if active {
            theme::key_hint()
        } else {
            theme::label()
        };
        let vs = if active {
            format!("{val}▏")
        } else {
            val.to_string()
        };
        Line::from(vec![
            Span::styled(format!("{label:<12}"), ls),
            Span::raw(vs),
        ])
    };

    let mut lines = vec![
        row("Format", fmt_str, em.active_field == 0),
        Line::from(""),
        row("Output", &em.path, em.active_field == 1),
    ];
    if em.format == ExportFormat::Hush {
        let masked = "•".repeat(em.password.chars().count());
        lines.push(Line::from(""));
        lines.push(row("Password", &masked, em.active_field == 2));
    } else {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "⚠ WARNING: Writes all passwords in plaintext! Delete securely after use.",
            theme::danger(),
        )));
    }
    if let Some(err) = &em.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(err.as_str(), theme::danger())));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Tab next · ←/→ format · Enter export · Esc cancel",
        theme::muted(),
    )));

    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn render_import(f: &mut Frame, app: &App, area: Rect) {
    let popup = centered_rect(64, 14, area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::border_focused())
        .title(Span::styled(
            " Import Vault (.hush / JSON / CSV) ",
            theme::title_style(),
        ));
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let im = &app.import_modal;
    let conflict_str = match im.conflict {
        ConflictMode::Skip => "Skip duplicates",
        ConflictMode::Overwrite => "Overwrite existing",
        ConflictMode::KeepBoth => "Keep both copies",
    };

    let row = |label: &str, val: &str, active: bool| -> Line {
        let ls = if active {
            theme::key_hint()
        } else {
            theme::label()
        };
        let vs = if active {
            format!("{val}▏")
        } else {
            val.to_string()
        };
        Line::from(vec![
            Span::styled(format!("{label:<12}"), ls),
            Span::raw(vs),
        ])
    };

    let masked = "•".repeat(im.password.chars().count());
    let mut lines = vec![
        row("Input file", &im.path, im.active_field == 0),
        Line::from(""),
        row("Conflicts", conflict_str, im.active_field == 1),
        Line::from(""),
        row("Password", &masked, im.active_field == 2),
        Line::from(Span::styled(
            "  (required only for encrypted .hush archives)",
            theme::muted(),
        )),
    ];
    if let Some(err) = &im.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(err.as_str(), theme::danger())));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Tab next · ←/→ conflict mode · Enter import · Esc cancel",
        theme::muted(),
    )));

    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn render_settings(f: &mut Frame, app: &App, area: Rect) {
    let popup = centered_rect(62, 16, area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::border_focused())
        .title(Span::styled(" Settings ", theme::title_style()));
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let sm = &app.settings_modal;
    let row = |label: &str, val: &str, active: bool| -> Line {
        let ls = if active {
            theme::key_hint()
        } else {
            theme::label()
        };
        let vs = if active {
            format!("{val}▏")
        } else {
            val.to_string()
        };
        Line::from(vec![
            Span::styled(format!("{label:<28}"), ls),
            Span::raw(vs),
        ])
    };

    let mut lines = vec![
        row(
            "Clipboard expiry (secs)",
            &sm.clipboard_ttl,
            sm.active_field == 0,
        ),
        row(
            "Auto-lock timeout (secs)",
            &sm.auto_lock,
            sm.active_field == 1,
        ),
        row(
            "Default password length",
            &sm.gen_length,
            sm.active_field == 2,
        ),
        row(
            "Audit max age (days)",
            &sm.max_age_days,
            sm.active_field == 3,
        ),
        row(
            "Audit min entropy (bits)",
            &sm.min_entropy,
            sm.active_field == 4,
        ),
        row(
            "Rolling .bak on save",
            if sm.backup_on_save {
                "[x] enabled"
            } else {
                "[ ] disabled"
            },
            sm.active_field == 5,
        ),
        Line::from(""),
        Line::from(Span::styled(
            "0 disables clipboard expiry or auto-lock.",
            theme::muted(),
        )),
    ];
    if let Some(err) = &sm.error {
        lines.push(Line::from(Span::styled(err.as_str(), theme::danger())));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Tab next · Space toggle · Enter save · Esc cancel",
        theme::muted(),
    )));

    f.render_widget(Paragraph::new(lines), inner);
}

fn render_confirm_delete(f: &mut Frame, app: &App, area: Rect) {
    let popup = centered_rect(52, 8, area);
    f.render_widget(Clear, popup);

    let title = app
        .current_entry()
        .map(|e| e.title.as_str())
        .unwrap_or("entry");
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::DANGER))
        .title(Span::styled(" Confirm Delete ", theme::danger()));
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let text = vec![
        Line::from(""),
        Line::from(format!("Delete '{title}' permanently?")),
        Line::from(""),
        Line::from(vec![
            Span::styled("y / Enter", theme::danger()),
            Span::raw(" delete    "),
            Span::styled("n / Esc", theme::key_hint()),
            Span::raw(" cancel"),
        ]),
    ];
    f.render_widget(Paragraph::new(text).alignment(Alignment::Center), inner);
}

fn render_help(f: &mut Frame, area: Rect) {
    let popup = centered_rect(64, 22, area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::border_focused())
        .title(Span::styled(" Keyboard Shortcuts ", theme::title_style()));
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let row = |k: &'static str, desc: &'static str| -> Line<'static> {
        Line::from(vec![
            Span::styled(format!("  {k:<16}"), theme::key_hint()),
            Span::raw(desc),
        ])
    };
    let lines = vec![
        row("/", "Focus fuzzy search filter"),
        row("j / k / ↑ / ↓", "Move selection"),
        row("Enter / y", "Copy password (or selected custom field)"),
        row("u / o", "Copy username / URL"),
        row("1-9 / J / K", "Copy or select custom field"),
        row("p", "Toggle password & secret field peek"),
        row("x", "Clear clipboard immediately"),
        row("a / e / d", "Add / edit / delete entry"),
        row("f / F", "Toggle favorite / filter favorites"),
        row("g", "Password & passphrase generator"),
        row("A", "Offline password health audit"),
        row("I / E", "Import / export (.hush, JSON, CSV)"),
        row("S", "Settings (buffer expiry, auto-lock, audit)"),
        row("L", "Lock vault & wipe memory"),
        row("?", "Toggle this help overlay"),
        row("q / Ctrl+C", "Quit (clipboard timer still expires)"),
        Line::from(""),
        Line::from(Span::styled(
            "  made by Murtaza Baanihali · https://dhem.io",
            theme::muted(),
        )),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width.saturating_sub(2));
    let h = height.min(area.height.saturating_sub(2));
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}
