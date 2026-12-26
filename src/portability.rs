use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::set_file_permissions_private;
use crate::crypto::KdfParams;
use crate::error::{HushError, Result};
use crate::model::{parse_tags, CustomField, Entry, FieldKind, VaultData};
use crate::vault::{atomic_write_file, looks_like_hush_vault, open_bytes, seal_bytes};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Hush,
    Json,
    Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    Auto,
    Hush,
    Json,
    Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictMode {
    #[default]
    Skip,
    Overwrite,
    KeepBoth,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlainJsonBundle {
    format: String,
    version: u32,
    exported_at: DateTime<Utc>,
    entries: Vec<Entry>,
}

#[derive(Debug, Default)]
pub struct ImportSummary {
    pub added: usize,
    pub overwritten: usize,
    pub skipped: usize,
    pub source_total: usize,
}

/// Filters vault entries by optional query/tag for selective export.
pub fn filter_entries_for_export(
    data: &VaultData,
    query: Option<&str>,
    tag: Option<&str>,
) -> VaultData {
    let q = query.unwrap_or("");
    let indices = data.filtered_indices(q, tag, false);
    let mut subset = VaultData::new();
    for idx in indices {
        subset.entries.push(data.entries[idx].clone());
    }
    subset
}

/// Exports `data` to `path` in either encrypted `.hush` format or plaintext JSON/CSV.
pub fn export_to_path(
    data: &VaultData,
    path: &Path,
    format: ExportFormat,
    password: Option<&[u8]>,
    kdf: KdfParams,
) -> Result<()> {
    let bytes = match format {
        ExportFormat::Hush => {
            let pw = password.ok_or_else(|| {
                HushError::Portability("Password is required for encrypted .hush export".into())
            })?;
            seal_bytes(data, pw, kdf)?
        }
        ExportFormat::Json => {
            let bundle = PlainJsonBundle {
                format: "hush-plain-json".to_string(),
                version: 1,
                exported_at: Utc::now(),
                entries: data.entries.clone(),
            };
            serde_json::to_vec_pretty(&bundle)?
        }
        ExportFormat::Csv => {
            let mut wtr = csv::Writer::from_writer(Vec::new());
            wtr.write_record([
                "title",
                "username",
                "password",
                "url",
                "tags",
                "notes",
                "favorite",
                "custom_fields_json",
            ])?;
            for entry in &data.entries {
                let tags = entry.tags.join(",");
                let fav = if entry.favorite { "true" } else { "false" };
                let cf_json = if entry.custom_fields.is_empty() {
                    String::new()
                } else {
                    serde_json::to_string(&entry.custom_fields)?
                };
                wtr.write_record([
                    entry.title.as_str(),
                    entry.username.as_str(),
                    entry.password.as_str(),
                    entry.url.as_str(),
                    tags.as_str(),
                    entry.notes.as_str(),
                    fav,
                    cf_json.as_str(),
                ])?;
            }
            wtr.into_inner()
                .map_err(|e| HushError::Portability(e.to_string()))?
        }
    };

    atomic_write_file(path, &bytes, false)?;
    set_file_permissions_private(path);
    Ok(())
}

/// Detects whether a file appears to be an encrypted `HUSHVLT` archive.
pub fn is_encrypted_file(path: &Path) -> Result<bool> {
    let bytes = fs::read(path)?;
    Ok(looks_like_hush_vault(&bytes))
}

/// Reads entries from `path`, supporting encrypted `.hush`, plain `hush` JSON,
/// Bitwarden JSON, `hush` CSV, and generic browser/Bitwarden CSV files.
pub fn read_entries_from_path(
    path: &Path,
    format: ImportFormat,
    password: Option<&[u8]>,
) -> Result<Vec<Entry>> {
    let bytes = fs::read(path)?;
    let resolved = match format {
        ImportFormat::Auto => detect_format(path, &bytes),
        other => other,
    };

    match resolved {
        ImportFormat::Hush => {
            let pw = password.ok_or_else(|| {
                HushError::Portability("Password is required to import encrypted .hush file".into())
            })?;
            let (_, _, mut data) = open_bytes(&bytes, pw)?;
            Ok(data.take_entries())
        }
        ImportFormat::Json => parse_json_entries(&bytes),
        ImportFormat::Csv => parse_csv_entries(&bytes),
        ImportFormat::Auto => unreachable!(),
    }
}

/// Merges imported entries into `target` according to `conflict_mode`.
pub fn merge_entries(
    target: &mut VaultData,
    incoming: Vec<Entry>,
    conflict_mode: ConflictMode,
) -> ImportSummary {
    let mut summary = ImportSummary {
        source_total: incoming.len(),
        ..Default::default()
    };

    for mut entry in incoming {
        if entry.id.trim().is_empty() {
            entry.id = Uuid::new_v4().to_string();
        }
        let existing_idx = target.entries.iter().position(|e| {
            e.title.eq_ignore_ascii_case(&entry.title)
                && e.username.eq_ignore_ascii_case(&entry.username)
        });

        match (existing_idx, conflict_mode) {
            (Some(_), ConflictMode::Skip) => {
                summary.skipped += 1;
            }
            (Some(idx), ConflictMode::Overwrite) => {
                let keep_id = target.entries[idx].id.clone();
                entry.id = keep_id;
                entry.touch();
                target.entries[idx] = entry;
                summary.overwritten += 1;
            }
            (Some(_), ConflictMode::KeepBoth) => {
                entry.id = Uuid::new_v4().to_string();
                entry.touch();
                target.entries.push(entry);
                summary.added += 1;
            }
            (None, _) => {
                if target.entries.iter().any(|e| e.id == entry.id) {
                    entry.id = Uuid::new_v4().to_string();
                }
                target.entries.push(entry);
                summary.added += 1;
            }
        }
    }

    if summary.added > 0 || summary.overwritten > 0 {
        target.touch();
    }
    summary
}

fn detect_format(path: &Path, bytes: &[u8]) -> ImportFormat {
    if looks_like_hush_vault(bytes) {
        return ImportFormat::Hush;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        match ext.to_lowercase().as_str() {
            "hush" => return ImportFormat::Hush,
            "json" => return ImportFormat::Json,
            "csv" => return ImportFormat::Csv,
            _ => {}
        }
    }
    let trimmed = bytes.iter().find(|b| !b.is_ascii_whitespace()).copied();
    if trimmed == Some(b'{') || trimmed == Some(b'[') {
        ImportFormat::Json
    } else {
        ImportFormat::Csv
    }
}

fn parse_json_entries(bytes: &[u8]) -> Result<Vec<Entry>> {
    // 1. Try hush plain JSON bundle
    if let Ok(bundle) = serde_json::from_slice::<PlainJsonBundle>(bytes) {
        return Ok(bundle.entries);
    }
    // 2. Try raw VaultData JSON
    if let Ok(mut vault) = serde_json::from_slice::<VaultData>(bytes) {
        return Ok(vault.take_entries());
    }
    // 3. Try raw Vec<Entry>
    if let Ok(entries) = serde_json::from_slice::<Vec<Entry>>(bytes) {
        return Ok(entries);
    }
    // 4. Try Bitwarden JSON export (`{ "items": [...] }`)
    let value: serde_json::Value = serde_json::from_slice(bytes)?;
    if let Some(items) = value.get("items").and_then(|v| v.as_array()) {
        let mut entries = Vec::new();
        for item in items {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("Untitled");
            let mut entry = Entry::new(name, "", "");
            if let Some(notes) = item.get("notes").and_then(|v| v.as_str()) {
                entry.notes = notes.to_string();
            }
            if item
                .get("favorite")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                entry.favorite = true;
            }
            if let Some(login) = item.get("login") {
                if let Some(u) = login.get("username").and_then(|v| v.as_str()) {
                    entry.username = u.to_string();
                }
                if let Some(p) = login.get("password").and_then(|v| v.as_str()) {
                    entry.set_password(p.to_string());
                }
                if let Some(uris) = login.get("uris").and_then(|v| v.as_array()) {
                    if let Some(first) = uris
                        .first()
                        .and_then(|u| u.get("uri"))
                        .and_then(|u| u.as_str())
                    {
                        entry.url = first.to_string();
                    }
                }
            }
            if let Some(fields) = item.get("fields").and_then(|v| v.as_array()) {
                for f in fields {
                    let fname = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let fval = f.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    let ftype = f.get("type").and_then(|v| v.as_i64()).unwrap_or(0);
                    if !fname.is_empty() {
                        let kind = if ftype == 1 {
                            FieldKind::Secret
                        } else {
                            FieldKind::Text
                        };
                        entry
                            .custom_fields
                            .push(CustomField::new(fname, fval, kind));
                    }
                }
            }
            entries.push(entry);
        }
        return Ok(entries);
    }

    Err(HushError::Portability(
        "Unrecognized JSON format. Expected hush plain JSON or Bitwarden JSON export.".into(),
    ))
}

fn parse_csv_entries(bytes: &[u8]) -> Result<Vec<Entry>> {
    let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(bytes);
    let headers: Vec<String> = rdr
        .headers()?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();

    let find_col = |candidates: &[&str]| -> Option<usize> {
        candidates
            .iter()
            .find_map(|c| headers.iter().position(|h| h == c))
    };

    // Supports hush CSV, Bitwarden CSV, Chrome CSV, and Firefox CSV seamlessly.
    let col_title = find_col(&["title", "name", "folder"]);
    let col_user = find_col(&["username", "login_username", "user", "email"]);
    let col_pass = find_col(&["password", "login_password", "pass"]);
    let col_url = find_col(&["url", "login_uri", "website", "uri"]);
    let col_tags = find_col(&["tags", "folder", "group"]);
    let col_notes = find_col(&["notes", "note", "comments"]);
    let col_fav = find_col(&["favorite", "fav"]);
    let col_cf = find_col(&["custom_fields_json", "fields"]);

    if col_title.is_none() && col_url.is_none() && col_pass.is_none() {
        return Err(HushError::Portability(
            "Unrecognized CSV headers. Expected columns like title/name, username, password, url."
                .into(),
        ));
    }

    let mut entries = Vec::new();
    for result in rdr.records() {
        let record = result?;
        let get =
            |idx: Option<usize>| -> &str { idx.and_then(|i| record.get(i)).unwrap_or("").trim() };

        let url = get(col_url);
        let raw_title = get(col_title);
        let title = if !raw_title.is_empty() {
            raw_title.to_string()
        } else if !url.is_empty() {
            url.to_string()
        } else {
            "Untitled".to_string()
        };

        let mut entry = Entry::new(title, get(col_user), get(col_pass));
        entry.url = url.to_string();
        entry.notes = get(col_notes).to_string();

        // Avoid copying title column into tags if both matched "folder"
        if col_tags != col_title {
            entry.tags = parse_tags(get(col_tags));
        }

        let fav_str = get(col_fav).to_lowercase();
        entry.favorite = matches!(fav_str.as_str(), "true" | "1" | "yes");

        let cf_raw = get(col_cf);
        if !cf_raw.is_empty() {
            if let Ok(fields) = serde_json::from_str::<Vec<CustomField>>(cf_raw) {
                entry.custom_fields = fields;
            }
        }
        entries.push(entry);
    }

    Ok(entries)
}
