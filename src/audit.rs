use std::collections::HashMap;

use chrono::Utc;
use serde::Serialize;

use crate::config::AuditConfig;
use crate::crypto::sha256_hex;
use crate::generator::{contains_common_pattern, estimate_entropy_bits, strength_for_entropy};
use crate::model::VaultData;

#[derive(Debug, Clone, Serialize)]
pub struct EntryRef {
    pub id: String,
    pub short_id: String,
    pub title: String,
    pub username: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WeakPasswordFinding {
    pub entry: EntryRef,
    pub entropy_bits: f64,
    pub strength: String,
    pub has_common_pattern: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OldPasswordFinding {
    pub entry: EntryRef,
    pub age_days: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReusedGroup {
    pub count: usize,
    pub entries: Vec<EntryRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CustomFieldFinding {
    pub entry: EntryRef,
    pub field_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub total_entries: usize,
    pub score: u8,
    pub min_entropy_bits: f64,
    pub max_password_age_days: i64,
    pub empty: Vec<EntryRef>,
    pub weak: Vec<WeakPasswordFinding>,
    pub reused: Vec<ReusedGroup>,
    pub old: Vec<OldPasswordFinding>,
    pub custom_field_issues: Vec<CustomFieldFinding>,
}

impl AuditReport {
    pub fn total_issues(&self) -> usize {
        self.empty.len()
            + self.weak.len()
            + self.reused.len()
            + self.old.len()
            + self.custom_field_issues.len()
    }

    pub fn is_clean(&self) -> bool {
        self.total_issues() == 0
    }
}

/// Runs a 100% offline security health audit over all vault entries.
/// Never outputs or stores plaintext passwords in the returned report.
pub fn run_audit(data: &VaultData, cfg: &AuditConfig) -> AuditReport {
    let now = Utc::now();
    let mut empty = Vec::new();
    let mut weak = Vec::new();
    let mut old = Vec::new();
    let mut custom_field_issues = Vec::new();
    let mut password_groups: HashMap<String, Vec<EntryRef>> = HashMap::new();

    for entry in &data.entries {
        let eref = EntryRef {
            id: entry.id.clone(),
            short_id: entry.short_id().to_string(),
            title: entry.title.clone(),
            username: entry.username.clone(),
        };

        if entry.password.is_empty() {
            empty.push(eref.clone());
        } else {
            let entropy = estimate_entropy_bits(&entry.password);
            let common = contains_common_pattern(&entry.password);
            if entropy < cfg.min_entropy_bits || common {
                weak.push(WeakPasswordFinding {
                    entry: eref.clone(),
                    entropy_bits: (entropy * 10.0).round() / 10.0,
                    strength: strength_for_entropy(entropy).label().to_string(),
                    has_common_pattern: common,
                });
            }

            let hash = sha256_hex(entry.password.as_bytes());
            password_groups.entry(hash).or_default().push(eref.clone());
        }

        let age_days = (now - entry.password_updated_at).num_days();
        if !entry.password.is_empty() && age_days >= cfg.max_password_age_days {
            old.push(OldPasswordFinding {
                entry: eref.clone(),
                age_days,
            });
        }

        // Inspect secret custom fields (API keys, SSH passphrases, recovery codes, etc.)
        for field in &entry.custom_fields {
            if !field.kind.is_secret() {
                continue;
            }
            if field.value.trim().is_empty() {
                custom_field_issues.push(CustomFieldFinding {
                    entry: eref.clone(),
                    field_name: field.name.clone(),
                    reason: "Empty secret field".into(),
                });
            } else if !entry.password.is_empty() && field.value == entry.password {
                custom_field_issues.push(CustomFieldFinding {
                    entry: eref.clone(),
                    field_name: field.name.clone(),
                    reason: "Reuses entry login password".into(),
                });
            }
        }
    }

    let mut reused: Vec<ReusedGroup> = password_groups
        .into_values()
        .filter(|group| group.len() > 1)
        .map(|entries| ReusedGroup {
            count: entries.len(),
            entries,
        })
        .collect();
    reused.sort_by_key(|a| std::cmp::Reverse(a.count));

    weak.sort_by(|a, b| {
        a.entropy_bits
            .partial_cmp(&b.entropy_bits)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    old.sort_by_key(|a| std::cmp::Reverse(a.age_days));

    let score = compute_score(
        data.entries.len(),
        &empty,
        &weak,
        &reused,
        &old,
        &custom_field_issues,
    );

    AuditReport {
        total_entries: data.entries.len(),
        score,
        min_entropy_bits: cfg.min_entropy_bits,
        max_password_age_days: cfg.max_password_age_days,
        empty,
        weak,
        reused,
        old,
        custom_field_issues,
    }
}

fn compute_score(
    total: usize,
    empty: &[EntryRef],
    weak: &[WeakPasswordFinding],
    reused: &[ReusedGroup],
    old: &[OldPasswordFinding],
    custom_issues: &[CustomFieldFinding],
) -> u8 {
    if total == 0 {
        return 100;
    }
    let denom = total as f64;
    let reused_entries: usize = reused.iter().map(|g| g.count).sum();

    let penalty = (empty.len() as f64 / denom) * 45.0
        + (weak.len() as f64 / denom) * 35.0
        + (reused_entries as f64 / denom) * 35.0
        + (old.len() as f64 / denom) * 15.0
        + (custom_issues.len() as f64 / denom) * 10.0;

    (100.0 - penalty).round().clamp(0.0, 100.0) as u8
}
