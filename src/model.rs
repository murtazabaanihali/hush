use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{HushError, Result};

pub const VAULT_DATA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    #[default]
    Text,
    Secret,
    Url,
    Note,
}

impl FieldKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FieldKind::Text => "text",
            FieldKind::Secret => "secret",
            FieldKind::Url => "url",
            FieldKind::Note => "note",
        }
    }

    pub fn next(&self) -> Self {
        match self {
            FieldKind::Text => FieldKind::Secret,
            FieldKind::Secret => FieldKind::Url,
            FieldKind::Url => FieldKind::Note,
            FieldKind::Note => FieldKind::Text,
        }
    }

    pub fn is_secret(&self) -> bool {
        matches!(self, FieldKind::Secret)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub kind: FieldKind,
}

impl CustomField {
    pub fn new(name: impl Into<String>, value: impl Into<String>, kind: FieldKind) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            kind,
        }
    }

    pub fn wipe(&mut self) {
        if self.kind.is_secret() {
            self.value.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    #[serde(default)]
    pub favorite: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub password_updated_at: DateTime<Utc>,
}

impl Entry {
    pub fn new(
        title: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4().to_string(),
            title: title.into(),
            username: username.into(),
            password: password.into(),
            url: String::new(),
            tags: Vec::new(),
            notes: String::new(),
            custom_fields: Vec::new(),
            favorite: false,
            created_at: now,
            updated_at: now,
            password_updated_at: now,
        }
    }

    /// Updates the password and resets `password_updated_at` only if the value actually changed.
    pub fn set_password(&mut self, new_password: String) {
        if self.password != new_password {
            self.password.zeroize();
            self.password = new_password;
            let now = Utc::now();
            self.password_updated_at = now;
            self.updated_at = now;
        }
    }

    pub fn touch(&mut self) {
        self.updated_at = Utc::now();
    }

    pub fn wipe(&mut self) {
        self.password.zeroize();
        self.notes.zeroize();
        for f in &mut self.custom_fields {
            f.wipe();
        }
    }

    /// Returns a relevance score if `query` matches this entry (higher is better).
    /// Empty query matches everything with score 0 (favorites bumped).
    pub fn match_score(&self, query: &str) -> Option<i64> {
        let q = query.trim().to_lowercase();
        let fav_bonus = if self.favorite { 5 } else { 0 };
        if q.is_empty() {
            return Some(fav_bonus);
        }

        let title = self.title.to_lowercase();
        if title == q {
            return Some(1000 + fav_bonus);
        }
        if title.starts_with(&q) {
            return Some(800 + fav_bonus);
        }
        if title.contains(&q) {
            return Some(600 + fav_bonus);
        }

        // Tag match
        if self.tags.iter().any(|t| t.to_lowercase() == q) {
            return Some(500 + fav_bonus);
        }
        if self.tags.iter().any(|t| t.to_lowercase().contains(&q)) {
            return Some(400 + fav_bonus);
        }

        // Username / URL match
        let user = self.username.to_lowercase();
        if user.contains(&q) {
            return Some(320 + fav_bonus);
        }
        let url = self.url.to_lowercase();
        if url.contains(&q) {
            return Some(280 + fav_bonus);
        }

        // Custom field names (and non-secret values)
        for f in &self.custom_fields {
            if f.name.to_lowercase().contains(&q) {
                return Some(220 + fav_bonus);
            }
            if !f.kind.is_secret() && f.value.to_lowercase().contains(&q) {
                return Some(200 + fav_bonus);
            }
        }

        // Notes match
        if self.notes.to_lowercase().contains(&q) {
            return Some(150 + fav_bonus);
        }

        // Fuzzy subsequence match on title
        if let Some(sub_score) = subsequence_score(&title, &q) {
            return Some(100 + sub_score + fav_bonus);
        }

        // ID prefix match
        if self.id.to_lowercase().starts_with(&q) {
            return Some(90 + fav_bonus);
        }

        None
    }

    pub fn field_by_name(&self, name: &str) -> Option<&CustomField> {
        let target = name.trim().to_lowercase();
        self.custom_fields
            .iter()
            .find(|f| f.name.to_lowercase() == target)
    }

    pub fn short_id(&self) -> &str {
        self.id.split('-').next().unwrap_or(&self.id)
    }

    pub fn has_tag(&self, tag: &str) -> bool {
        let target = tag.trim().to_lowercase();
        self.tags.iter().any(|t| t.to_lowercase() == target)
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Simple subsequence matcher that rewards consecutive hits and earlier positions.
fn subsequence_score(haystack: &str, needle: &str) -> Option<i64> {
    let mut h_chars = haystack.chars().enumerate();
    let mut score = 0i64;
    let mut last_idx: Option<usize> = None;

    for nc in needle.chars() {
        let mut found = false;
        for (idx, hc) in h_chars.by_ref() {
            if hc == nc {
                score += 10;
                if let Some(prev) = last_idx {
                    if idx == prev + 1 {
                        score += 15; // consecutive bonus
                    }
                } else if idx == 0 {
                    score += 10; // start bonus
                }
                last_idx = Some(idx);
                found = true;
                break;
            }
        }
        if !found {
            return None;
        }
    }
    Some(score)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultData {
    #[serde(default = "default_vault_data_version")]
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub entries: Vec<Entry>,
}

fn default_vault_data_version() -> u32 {
    VAULT_DATA_VERSION
}

impl Default for VaultData {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultData {
    pub fn new() -> Self {
        let now = Utc::now();
        Self {
            version: VAULT_DATA_VERSION,
            created_at: now,
            updated_at: now,
            entries: Vec::new(),
        }
    }

    pub fn touch(&mut self) {
        self.updated_at = Utc::now();
    }

    pub fn wipe(&mut self) {
        for entry in &mut self.entries {
            entry.wipe();
        }
    }

    /// Moves entries out of `VaultData` without cloning secrets in memory.
    pub fn take_entries(&mut self) -> Vec<Entry> {
        std::mem::take(&mut self.entries)
    }

    pub fn filtered_indices(
        &self,
        query: &str,
        tag: Option<&str>,
        favorites_only: bool,
    ) -> Vec<usize> {
        let mut scored: Vec<(usize, i64, &str)> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                if favorites_only && !e.favorite {
                    return false;
                }
                if let Some(t) = tag {
                    if !t.trim().is_empty() && !e.has_tag(t) {
                        return false;
                    }
                }
                true
            })
            .filter_map(|(i, e)| e.match_score(query).map(|s| (i, s, e.title.as_str())))
            .collect();

        scored.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.2.to_lowercase().cmp(&b.2.to_lowercase()))
        });
        scored.into_iter().map(|(i, _, _)| i).collect()
    }

    /// Resolves an entry index by exact ID, ID prefix, exact title (case-insensitive),
    /// or unique substring match.
    pub fn resolve_index(&self, query: &str) -> Result<usize> {
        let q = query.trim();
        if q.is_empty() {
            return Err(HushError::InvalidInput(
                "Entry query cannot be empty".into(),
            ));
        }
        let q_lower = q.to_lowercase();

        // 1. Exact ID
        if let Some(idx) = self.entries.iter().position(|e| e.id == q) {
            return Ok(idx);
        }

        // 2. Exact title (case-insensitive)
        let exact_title: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.title.to_lowercase() == q_lower)
            .map(|(i, _)| i)
            .collect();
        if exact_title.len() == 1 {
            return Ok(exact_title[0]);
        }
        if exact_title.len() > 1 {
            return Err(ambiguous_error(q, &exact_title, &self.entries));
        }

        // 3. Unique ID prefix
        let id_prefix: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.id.to_lowercase().starts_with(&q_lower))
            .map(|(i, _)| i)
            .collect();
        if id_prefix.len() == 1 {
            return Ok(id_prefix[0]);
        }

        // 4. Substring on title / username
        let partial: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                e.title.to_lowercase().contains(&q_lower)
                    || e.username.to_lowercase().contains(&q_lower)
            })
            .map(|(i, _)| i)
            .collect();
        match partial.len() {
            0 => Err(HushError::EntryNotFound(q.to_string())),
            1 => Ok(partial[0]),
            _ => Err(ambiguous_error(q, &partial, &self.entries)),
        }
    }
}

impl Drop for VaultData {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn ambiguous_error(query: &str, indices: &[usize], entries: &[Entry]) -> HushError {
    let matches = indices
        .iter()
        .take(5)
        .map(|&i| {
            let e = &entries[i];
            if e.username.is_empty() {
                format!("{} [{}]", e.title, e.short_id())
            } else {
                format!("{} ({}) [{}]", e.title, e.username, e.short_id())
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    HushError::AmbiguousQuery {
        query: query.to_string(),
        matches,
    }
}

/// Parse a `key=value` string into `(key, value)`.
pub fn parse_key_value(raw: &str) -> Result<(String, String)> {
    let (k, v) = raw
        .split_once('=')
        .ok_or_else(|| HushError::InvalidInput(format!("Expected 'key=value', got '{raw}'")))?;
    let key = k.trim();
    if key.is_empty() {
        return Err(HushError::InvalidInput("Field name cannot be empty".into()));
    }
    Ok((key.to_string(), v.to_string()))
}

/// Parse comma-separated tags, trimming whitespace and dropping empties/duplicates.
pub fn parse_tags(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let tag = part.trim();
        if !tag.is_empty()
            && !out
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(tag))
        {
            out.push(tag.to_string());
        }
    }
    out
}
