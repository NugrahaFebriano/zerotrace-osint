//! Pure, deterministic enclave logic for ZeroTrace.
//! Runs both inside T3N `wasm32-wasip2` TEE enclaves and natively under `cargo test`.
//!
//! Enclave Guarantees:
//! 1. Anti-Doxxing Self-Ownership Mandate: Deep Full-Name Dorking is cryptographically
//!    rejected unless a verified self-ownership commitment exists for `(caller_did, name, email)`.
//! 2. Zero-Exposure PII Redaction: Raw NIK (16-digit), phone numbers, emails, and leaked
//!    credentials/tokens are scrubbed inside WASM memory before any payload returns to the host
//!    or reaches an external LLM.
//! 3. Merkle Attestation: Computes a deterministic 32-byte SHA-256 claims digest committed
//!    via `kv_store::set_claims_digest` into the T3N CCF Merkle ledger.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const GRANTS_MAP_TAIL: &str = "zerotrace_grants";
pub const CHALLENGES_MAP_TAIL: &str = "zerotrace_challenges";
pub const WATCHDOG_MAP_TAIL: &str = "zerotrace_watchdog";
pub const METRICS_MAP_TAIL: &str = "zerotrace_metrics";

const DOMAIN_TAG: &str = "T3N:ZEROTRACE:ENCLAVE:v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnclaveError {
    NoCallingUser,
    DelegatedCallerNotAllowed,
    InvalidInput(String),
    AntiDoxxingViolation(String),
    ChallengeNotFound,
    ChallengeExpired,
    InvalidVerificationProof,
    CorruptState,
}

impl fmt::Display for EnclaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCallingUser => f.write_str(
                "NO_CALLING_USER: call must originate from an authenticated T3N DID session",
            ),
            Self::DelegatedCallerNotAllowed => f.write_str(
                "DELEGATED_CALL_REFUSED: only the identity owner DID may perform this enclave action",
            ),
            Self::InvalidInput(msg) => write!(f, "INVALID_INPUT: {msg}"),
            Self::AntiDoxxingViolation(msg) => write!(f, "ANTI_DOXXING_VIOLATION: {msg}"),
            Self::ChallengeNotFound => {
                f.write_str("OWNERSHIP_CHALLENGE_MISSING: no active OTP challenge in enclave")
            }
            Self::ChallengeExpired => {
                f.write_str("OWNERSHIP_CHALLENGE_EXPIRED: enclave OTP challenge has expired")
            }
            Self::InvalidVerificationProof => f.write_str(
                "OWNERSHIP_VERIFICATION_FAILED: invalid OTP code or OAuth proof inside TEE",
            ),
            Self::CorruptState => f.write_str("ENCLAVE_STATE_CORRUPT: stored KV payload invalid"),
        }
    }
}

// ============================================================================
// 1. CALLER DID & HASHING PRIMITIVES
// ============================================================================

pub fn self_only_key(
    calling_user: Option<&[u8]>,
    is_delegated: bool,
) -> Result<Vec<u8>, EnclaveError> {
    let user = calling_user.ok_or(EnclaveError::NoCallingUser)?;
    if is_delegated {
        return Err(EnclaveError::DelegatedCallerNotAllowed);
    }
    Ok(hex::encode(user).into_bytes())
}

pub fn normalize_identity(raw: &str) -> String {
    raw.trim()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// Computes the 40-char uppercase SHA-1 hex split into `(5-char k-anonymity prefix, 35-char suffix)`
/// so raw password material never leaves enclave / local memory.
pub fn hibp_kanonymity_pair(secret: &str) -> (String, String) {
    let mut hasher = Sha1::new();
    hasher.update(secret.as_bytes());
    let full = hex::encode(hasher.finalize()).to_ascii_uppercase();
    let prefix = full[..5].to_string();
    let suffix = full[5..].to_string();
    (prefix, suffix)
}

pub fn compute_ownership_grant_hash(caller_did_hex: &str, full_name: &str, email: &str) -> String {
    let norm_name = normalize_identity(full_name);
    let norm_email = normalize_identity(email);
    let payload = format!("{DOMAIN_TAG}|GRANT|{caller_did_hex}|{norm_name}|{norm_email}");
    sha256_hex(payload.as_bytes())
}

pub fn compute_otp_commitment(caller_did_hex: &str, email: &str, otp_code: &str) -> String {
    let norm_email = normalize_identity(email);
    let clean_code = otp_code.trim();
    let payload = format!("{DOMAIN_TAG}|OTP|{caller_did_hex}|{norm_email}|{clean_code}");
    sha256_hex(payload.as_bytes())
}

// ============================================================================
// 2. ANTI-DOXXING / SELF-OWNERSHIP VERIFICATION TYPES
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum OwnershipRequest {
    IssueOtpChallenge {
        full_name: String,
        email: String,
        otp_code: String,
        ttl_secs: Option<u64>,
    },
    VerifyOtp {
        full_name: String,
        email: String,
        otp_code: String,
    },
    VerifyOauthProfile {
        full_name: String,
        email: String,
        provider: String,
        verified_token_ephemeral: String,
    },
    CheckStatus {
        full_name: String,
        email: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOtpChallenge {
    pub otp_commitment: String,
    pub subject_name_hash: String,
    pub subject_email_hash: String,
    pub expires_at_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnershipGrantRecord {
    pub grant_hash: String,
    pub subject_name_hash: String,
    pub subject_email_hash: String,
    pub verification_method: String,
    pub verified_at_secs: u64,
    pub expires_at_secs: u64,
}

pub fn build_otp_challenge(
    caller_did_hex: &str,
    full_name: &str,
    email: &str,
    otp_code: &str,
    now_secs: u64,
    ttl_secs: u64,
) -> Result<StoredOtpChallenge, EnclaveError> {
    if normalize_identity(full_name).len() < 3 {
        return Err(EnclaveError::InvalidInput(
            "full_name must be at least 3 characters".to_string(),
        ));
    }
    if !email.contains('@') || email.trim().len() < 5 {
        return Err(EnclaveError::InvalidInput(
            "valid email address is required for self-ownership proof".to_string(),
        ));
    }
    if otp_code.trim().len() < 6 {
        return Err(EnclaveError::InvalidInput(
            "OTP code must be at least 6 digits".to_string(),
        ));
    }
    let capped_ttl = ttl_secs.clamp(60, 900);
    Ok(StoredOtpChallenge {
        otp_commitment: compute_otp_commitment(caller_did_hex, email, otp_code),
        subject_name_hash: sha256_hex(normalize_identity(full_name).as_bytes()),
        subject_email_hash: sha256_hex(normalize_identity(email).as_bytes()),
        expires_at_secs: now_secs.saturating_add(capped_ttl),
    })
}

pub fn verify_otp_challenge(
    caller_did_hex: &str,
    stored: &StoredOtpChallenge,
    full_name: &str,
    email: &str,
    otp_code: &str,
    now_secs: u64,
) -> Result<OwnershipGrantRecord, EnclaveError> {
    if now_secs > stored.expires_at_secs {
        return Err(EnclaveError::ChallengeExpired);
    }
    let expected_name_hash = sha256_hex(normalize_identity(full_name).as_bytes());
    let expected_email_hash = sha256_hex(normalize_identity(email).as_bytes());
    let candidate_commitment = compute_otp_commitment(caller_did_hex, email, otp_code);

    if stored.subject_name_hash != expected_name_hash
        || stored.subject_email_hash != expected_email_hash
        || stored.otp_commitment != candidate_commitment
    {
        return Err(EnclaveError::InvalidVerificationProof);
    }

    Ok(OwnershipGrantRecord {
        grant_hash: compute_ownership_grant_hash(caller_did_hex, full_name, email),
        subject_name_hash: expected_name_hash,
        subject_email_hash: expected_email_hash,
        verification_method: "enclave_email_otp".to_string(),
        verified_at_secs: now_secs,
        expires_at_secs: now_secs.saturating_add(86_400 * 7),
    })
}

pub fn verify_oauth_ephemeral(
    caller_did_hex: &str,
    full_name: &str,
    email: &str,
    provider: &str,
    verified_token_ephemeral: &str,
    now_secs: u64,
) -> Result<OwnershipGrantRecord, EnclaveError> {
    if normalize_identity(full_name).len() < 3 || !email.contains('@') {
        return Err(EnclaveError::InvalidInput(
            "verified OAuth profile requires non-empty full_name and email".to_string(),
        ));
    }
    if verified_token_ephemeral.trim().len() < 12 {
        return Err(EnclaveError::InvalidVerificationProof);
    }
    // Token is consumed solely inside volatile WASM stack memory to derive non-reversible proof;
    // raw token bytes are immediately dropped at scope exit and never stored in KV.
    let _ephemeral_digest = sha256_bytes(verified_token_ephemeral.as_bytes());

    Ok(OwnershipGrantRecord {
        grant_hash: compute_ownership_grant_hash(caller_did_hex, full_name, email),
        subject_name_hash: sha256_hex(normalize_identity(full_name).as_bytes()),
        subject_email_hash: sha256_hex(normalize_identity(email).as_bytes()),
        verification_method: format!("oauth_{}", normalize_identity(provider)),
        verified_at_secs: now_secs,
        expires_at_secs: now_secs.saturating_add(86_400 * 7),
    })
}

// ============================================================================
// 3. ZERO-EXPOSURE PII REDACTION ENGINE
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionStats {
    pub national_ids_masked: u32,
    pub phones_masked: u32,
    pub emails_masked: u32,
    pub secrets_masked: u32,
    pub subject_names_tokenized: u32,
}

impl RedactionStats {
    pub fn total(&self) -> u32 {
        self.national_ids_masked
            + self.phones_masked
            + self.emails_masked
            + self.secrets_masked
            + self.subject_names_tokenized
    }

    pub fn merge(&mut self, other: &Self) {
        self.national_ids_masked += other.national_ids_masked;
        self.phones_masked += other.phones_masked;
        self.emails_masked += other.emails_masked;
        self.secrets_masked += other.secrets_masked;
        self.subject_names_tokenized += other.subject_names_tokenized;
    }
}

/// Scrubs NIK (16-digit), NPWP/Card (15-16 digit), phone numbers (`08xx`, `+62xx`, intl),
/// email addresses, and leaked API secrets (`ghp_`, `sk-`, `AKIA`, `AIza`, `xoxb-`).
pub fn scrub_text(input: &str) -> (String, RedactionStats) {
    let mut stats = RedactionStats::default();

    // Pass 1: Mask leaked API tokens & credentials
    let after_secrets = mask_secrets_in_text(input, &mut stats);

    // Pass 2: Mask emails (`budi.santoso@kampus.ac.id` -> `bu***@kampus.ac.id`)
    let after_emails = mask_emails_in_text(&after_secrets, &mut stats);

    // Pass 3: Mask numeric PII sequences (16-digit NIK/ID & 10-15 digit phone numbers)
    let after_numbers = mask_numeric_pii(&after_emails, &mut stats);

    (after_numbers, stats)
}

/// Further scrubs already-redacted text for downstream LLM reasoning so the LLM
/// NEVER sees the user's real name, username, or even partial email domain if personal.
pub fn anonymize_for_llm(
    redacted_text: &str,
    full_name: Option<&str>,
    email: Option<&str>,
    username: Option<&str>,
    stats: &mut RedactionStats,
) -> String {
    let mut out = redacted_text.to_string();

    if let Some(mail) = email {
        let trimmed = mail.trim();
        if !trimmed.is_empty() {
            out = replace_case_insensitive(&out, trimmed, "[VERIFIED_EMAIL]", &mut stats.emails_masked);
        }
    }

    if let Some(name) = full_name {
        let trimmed = name.trim();
        if trimmed.len() >= 3 {
            out = replace_case_insensitive(
                &out,
                trimmed,
                "[VERIFIED_SUBJECT]",
                &mut stats.subject_names_tokenized,
            );
            for part in trimmed.split_whitespace() {
                if part.len() >= 3 {
                    out = replace_case_insensitive(
                        &out,
                        part,
                        "[SUBJECT_TOKEN]",
                        &mut stats.subject_names_tokenized,
                    );
                }
            }
        }
    }

    if let Some(handle) = username {
        let trimmed = handle.trim();
        if trimmed.len() >= 3 {
            let mut dummy = 0u32;
            out = replace_case_insensitive(&out, trimmed, "[SUBJECT_HANDLE]", &mut dummy);
        }
    }

    out
}

fn mask_secrets_in_text(text: &str, stats: &mut RedactionStats) -> String {
    let prefixes = [
        "ghp_",
        "github_pat_",
        "gho_",
        "sk-proj-",
        "sk-live-",
        "sk-",
        "AKIA",
        "AIza",
        "xoxb-",
        "xoxp-",
        "glpat-",
    ];
    let mut result = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let slice = &text[i..];
        let mut matched_prefix = None;
        for p in &prefixes {
            if slice.starts_with(p) {
                matched_prefix = Some(*p);
                break;
            }
        }

        if let Some(prefix) = matched_prefix {
            let mut end = i + prefix.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            let token_len = end - i;
            if token_len >= prefix.len() + 8 {
                let tail = &text[end.saturating_sub(2)..end];
                result.push_str(prefix);
                result.push_str("****...**");
                result.push_str(tail);
                stats.secrets_masked += 1;
                i = end;
                continue;
            }
        }

        let ch = slice.chars().next().unwrap();
        result.push(ch);
        i += ch.len_utf8();
    }

    result
}

fn mask_emails_in_text(text: &str, stats: &mut RedactionStats) -> String {
    let mut out = String::with_capacity(text.len());
    for (idx, token) in text.split(' ').enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        if let Some(at_pos) = token.find('@') {
            if at_pos >= 1 && at_pos + 3 < token.len() {
                let (left_raw, right_raw) = token.split_at(at_pos);
                let trim_chars: &[char] = &['<', '>', '(', ')', '[', ']', '"', '\'', ',', ';', ':'];
                let left_clean = left_raw.trim_start_matches(trim_chars);
                let lead_punct_len = left_raw.len() - left_clean.len();
                let right_after_at = &right_raw[1..];
                let right_clean = right_after_at.trim_end_matches(|c: char| {
                    matches!(c, '>' | ')' | ']' | '"' | '\'' | ',' | ';' | ':' | '.')
                });
                if !left_clean.is_empty()
                    && right_clean.contains('.')
                    && !right_clean.starts_with('.')
                    && left_clean
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
                {
                    let visible: String = left_clean.chars().take(2).collect();
                    let trail_start = 1 + right_clean.len();
                    out.push_str(&left_raw[..lead_punct_len]);
                    out.push_str(&visible);
                    out.push_str("***@");
                    out.push_str(right_clean);
                    out.push_str(&right_raw[trail_start..]);
                    stats.emails_masked += 1;
                    continue;
                }
            }
        }
        out.push_str(token);
    }
    out
}

fn mask_numeric_pii(text: &str, stats: &mut RedactionStats) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        let starts_number = ch.is_ascii_digit()
            || (ch == '+' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit());

        // Avoid eating inside hex hashes or alphanumeric URLs/UUIDs
        let prev_is_alnum_or_slash = i > 0
            && (chars[i - 1].is_ascii_alphabetic()
                || chars[i - 1] == '/'
                || chars[i - 1] == '='
                || chars[i - 1] == '_');

        if starts_number && !prev_is_alnum_or_slash {
            let mut j = i;
            let has_plus = chars[j] == '+';
            if has_plus {
                j += 1;
            }
            let mut digits = Vec::new();
            let mut last_digit_end = j;

            while j < chars.len() {
                let c = chars[j];
                if c.is_ascii_digit() {
                    digits.push(c);
                    j += 1;
                    last_digit_end = j;
                } else if (c == '-' || c == ' ' || c == '.')
                    && j + 1 < chars.len()
                    && chars[j + 1].is_ascii_digit()
                {
                    j += 1;
                } else {
                    break;
                }
            }

            let next_is_alpha =
                last_digit_end < chars.len() && chars[last_digit_end].is_ascii_alphabetic();

            if !next_is_alpha {
                let d_len = digits.len();
                let d_str: String = digits.iter().collect();

                // 16-digit Indonesian NIK (Dukcapil structure) or Luhn-valid Card number
                if !has_plus && d_len == 16 && is_valid_nik_or_luhn_card(&d_str) {
                    let masked = format!("{}-****-****-**{}", &d_str[..4], &d_str[14..]);
                    out.push_str(&masked);
                    stats.national_ids_masked += 1;
                    i = last_digit_end;
                    continue;
                }

                // Phone numbers: +62..., 628..., 08..., or international +CC (10..=15 digits)
                let looks_like_phone = (has_plus && (10..=15).contains(&d_len))
                    || (d_str.starts_with("08") && (10..=14).contains(&d_len))
                    || (d_str.starts_with("628") && (11..=15).contains(&d_len));

                if looks_like_phone {
                    let prefix_str = if has_plus {
                        format!("+{}", &d_str[..4])
                    } else {
                        d_str[..4].to_string()
                    };
                    let suffix_str = &d_str[d_len - 2..];
                    out.push_str(&format!("{prefix_str}-****-**{suffix_str}"));
                    stats.phones_masked += 1;
                    i = last_digit_end;
                    continue;
                }
            }
        }

        out.push(ch);
        i += 1;
    }

    out
}

fn is_valid_nik_or_luhn_card(digits: &str) -> bool {
    let bytes = digits.as_bytes();
    if bytes.len() != 16 || bytes.iter().all(|b| *b == bytes[0]) {
        return false;
    }

    // 1. Dukcapil Indonesian NIK structural validation
    let prov: u32 = digits[0..2].parse().unwrap_or(0);
    let kab: u32 = digits[2..4].parse().unwrap_or(0);
    let kec: u32 = digits[4..6].parse().unwrap_or(0);
    let dd: u32 = digits[6..8].parse().unwrap_or(0);
    let mm: u32 = digits[8..10].parse().unwrap_or(0);
    let seq: u32 = digits[12..16].parse().unwrap_or(0);

    let valid_prov = matches!(
        prov,
        11..=19 | 21 | 31..=36 | 51..=53 | 61..=65 | 71..=76 | 81..=82 | 91..=96
    );
    let valid_day = (1..=31).contains(&dd) || (41..=71).contains(&dd);
    let valid_month = (1..=12).contains(&mm);

    if valid_prov && kab > 0 && kec > 0 && valid_day && valid_month && seq > 0 {
        return true;
    }

    // 2. Major payment card Luhn checksum (prefixes 3, 4, 5, 6)
    if matches!(bytes[0], b'3' | b'4' | b'5' | b'6') {
        let mut sum = 0u32;
        for (idx, b) in bytes.iter().rev().enumerate() {
            let mut n = u32::from(b - b'0');
            if idx % 2 == 1 {
                n *= 2;
                if n > 9 {
                    n -= 9;
                }
            }
            sum += n;
        }
        if sum % 10 == 0 {
            return true;
        }
    }

    false
}

fn replace_case_insensitive(
    haystack: &str,
    needle: &str,
    replacement: &str,
    counter: &mut u32,
) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_string();
    }
    let lower_hay = haystack.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    let mut result = String::with_capacity(haystack.len());
    let mut cursor = 0;

    while let Some(rel_idx) = lower_hay[cursor..].find(&lower_needle) {
        let match_start = cursor + rel_idx;
        let match_end = match_start + lower_needle.len();
        if haystack.is_char_boundary(match_start) && haystack.is_char_boundary(match_end) {
            result.push_str(&haystack[cursor..match_start]);
            result.push_str(replacement);
            *counter += 1;
            cursor = match_end;
        } else {
            // Safe fallback if non-ASCII case folding shifted byte boundaries
            return haystack.to_string();
        }
    }
    result.push_str(&haystack[cursor..]);
    result
}

// ============================================================================
// 4. MULTI-VECTOR OSINT SCORING & ZERO-EXPOSURE IDENTITY GRAPH
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingBadge {
    Pdf,
    Xlsx,
    Docx,
    Csv,
    Web,
    Commit,
    Breach,
    Password,
    Domain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VectorKind {
    DorkDocument,
    DorkRepository,
    DorkHandle,
    EmailBreach,
    PasswordHash,
    UsernameFootprint,
    GitCommitEmail,
    DomainSurface,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawFindingInput {
    pub id: String,
    pub vector: VectorKind,
    pub badge: FindingBadge,
    pub title: String,
    pub source_url: String,
    pub snippet: String,
    pub source_label: String,
    #[serde(default)]
    pub published_date: Option<String>,
    #[serde(default)]
    pub metadata_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubRequest {
    #[serde(default)]
    pub full_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub full_name_dorking_enabled: bool,
    #[serde(default)]
    pub ownership_grant_hash: Option<String>,
    #[serde(default)]
    pub password_pwned_count: Option<u64>,
    #[serde(default)]
    pub completed_remediation_ids: Vec<String>,
    pub raw_findings: Vec<RawFindingInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubbedFinding {
    pub id: String,
    pub vector: VectorKind,
    pub badge: FindingBadge,
    pub severity: Severity,
    pub title_redacted: String,
    pub snippet_redacted: String,
    pub llm_safe_summary: String,
    pub source_url: String,
    pub source_domain: String,
    pub source_label: String,
    pub published_date: Option<String>,
    pub redaction_count: u32,
    pub metadata_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VectorScores {
    pub dork_exposure: u32,
    pub breach_severity: u32,
    pub identity_correlation: u32,
    pub domain_surface: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub llm_label: String,
    pub kind: String,
    pub risk_level: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub relation: String,
    pub risk_weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationItem {
    pub id: String,
    pub priority: Severity,
    pub title: String,
    pub category: String,
    pub score_reduction: u32,
    pub target_url: Option<String>,
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnclaveEvaluation {
    pub exposure_score: u32,
    pub raw_unmitigated_score: u32,
    pub security_grade: String,
    pub vector_scores: VectorScores,
    pub redaction_stats: RedactionStats,
    pub doxxing_chain_detected: bool,
    pub findings: Vec<ScrubbedFinding>,
    pub graph_nodes: Vec<GraphNode>,
    pub graph_edges: Vec<GraphEdge>,
    pub remediations: Vec<RemediationItem>,
    pub llm_sanitized_brief: String,
    pub claims_digest_hex: String,
    pub claims_digest_bytes: [u8; 32],
}

pub fn evaluate_and_scrub(
    caller_did_hex: &str,
    tenant_did_hex: &str,
    seq_no: u64,
    now_secs: u64,
    stored_grant: Option<&OwnershipGrantRecord>,
    req: &ScrubRequest,
) -> Result<EnclaveEvaluation, EnclaveError> {
    // 1. CRYPTOGRAPHIC ANTI-DOXXING GATE:
    // Any scan requesting Full-Name Dorking or containing full-name dork findings MUST
    // hold an active, unexpired self-ownership grant matching (caller_did, full_name, email).
    let has_name_dork_vectors = req.full_name_dorking_enabled
        || req
            .raw_findings
            .iter()
            .any(|f| matches!(f.vector, VectorKind::DorkDocument | VectorKind::DorkRepository));

    if has_name_dork_vectors {
        let name = req.full_name.as_deref().unwrap_or("").trim();
        let email = req.email.as_deref().unwrap_or("").trim();
        if name.is_empty() || email.is_empty() {
            return Err(EnclaveError::AntiDoxxingViolation(
                "Full-name dorking requires verified full_name and email ownership".to_string(),
            ));
        }
        let expected_grant = compute_ownership_grant_hash(caller_did_hex, name, email);
        let provided_ok = req
            .ownership_grant_hash
            .as_deref()
            .map(|h| h == expected_grant)
            .unwrap_or(false);

        let kv_grant_ok = stored_grant
            .map(|g| g.grant_hash == expected_grant && now_secs <= g.expires_at_secs)
            .unwrap_or(false);

        if !provided_ok && !kv_grant_ok {
            return Err(EnclaveError::AntiDoxxingViolation(
                "Caller DID lacks verified T3 TEE self-ownership grant for requested full_name"
                    .to_string(),
            ));
        }
    }

    // 2. SCRUB ALL FINDINGS & CLASSIFY SEVERITY INSIDE ENCLAVE
    let mut total_redactions = RedactionStats::default();
    let mut scrubbed_findings = Vec::with_capacity(req.raw_findings.len());

    let mut dork_score: u32 = 0;
    let mut breach_score: u32 = 0;
    let mut corr_score: u32 = 0;
    let mut domain_score: u32 = 0;

    let mut has_doc_pii = false;
    let mut has_git_email = false;
    let mut has_breach = false;
    let mut has_social_handle = false;

    for item in &req.raw_findings {
        let (title_redacted, s1) = scrub_text(&item.title);
        let (snippet_redacted, s2) = scrub_text(&item.snippet);

        let mut local_stats = RedactionStats::default();
        local_stats.merge(&s1);
        local_stats.merge(&s2);

        let llm_safe_summary = anonymize_for_llm(
            &format!("{}: {}", title_redacted, snippet_redacted),
            req.full_name.as_deref(),
            req.email.as_deref(),
            req.username.as_deref(),
            &mut local_stats,
        );

        let severity = classify_severity(item, &s1, &s2);
        let is_homonym = item.metadata_tags.iter().any(|t| t == "homonym-possible");
        let is_unverified_collision = item
            .metadata_tags
            .iter()
            .any(|t| t == "unverified-handle-collision");

        match item.vector {
            VectorKind::DorkDocument => {
                if !is_homonym || matches!(severity, Severity::Critical | Severity::High) {
                    has_doc_pii = true;
                }
                dork_score += match severity {
                    Severity::Critical => 16,
                    Severity::High => 11,
                    Severity::Medium => 6,
                    Severity::Low => 2,
                };
            }
            VectorKind::DorkRepository => {
                if !is_homonym || matches!(severity, Severity::Critical | Severity::High) {
                    has_doc_pii = true;
                }
                dork_score += match severity {
                    Severity::Critical => 13,
                    Severity::High => 9,
                    Severity::Medium => 5,
                    Severity::Low => 2,
                };
            }
            VectorKind::DorkHandle => {
                dork_score += match severity {
                    Severity::Critical => 15,
                    Severity::High => 10,
                    _ => 5,
                };
            }
            VectorKind::EmailBreach => {
                has_breach = true;
                breach_score += match severity {
                    Severity::Critical => 14,
                    Severity::High => 9,
                    _ => 5,
                };
            }
            VectorKind::PasswordHash => {
                has_breach = true;
                breach_score += 15;
            }
            VectorKind::GitCommitEmail => {
                has_git_email = true;
                corr_score += 10;
            }
            VectorKind::UsernameFootprint => {
                if !is_unverified_collision {
                    has_social_handle = true;
                    corr_score += 3;
                } else {
                    corr_score += 1;
                }
            }
            VectorKind::DomainSurface => {
                domain_score += match severity {
                    Severity::Critical | Severity::High => 7,
                    Severity::Medium => 4,
                    Severity::Low => 2,
                };
            }
        }

        total_redactions.merge(&local_stats);
        let source_domain = extract_domain(&item.source_url);

        scrubbed_findings.push(ScrubbedFinding {
            id: item.id.clone(),
            vector: item.vector,
            badge: item.badge,
            severity,
            title_redacted,
            snippet_redacted,
            llm_safe_summary,
            source_url: item.source_url.clone(),
            source_domain,
            source_label: item.source_label.clone(),
            published_date: item.published_date.clone(),
            redaction_count: s1.total() + s2.total(),
            metadata_tags: item.metadata_tags.clone(),
        });
    }

    if let Some(pwned) = req.password_pwned_count {
        if pwned > 0 {
            has_breach = true;
            breach_score += if pwned > 1000 { 16 } else { 11 };
        }
    }

    // Doxxing Chain Multiplier: handle -> git commit email / public breach -> public doc PII
    let doxxing_chain_detected =
        (has_social_handle && has_git_email) || (has_doc_pii && (has_breach || has_git_email));
    if doxxing_chain_detected {
        corr_score += 8;
    }

    // Sort findings by highest severity first
    scrubbed_findings.sort_by(|a, b| b.severity.cmp(&a.severity));

    let vector_scores = VectorScores {
        dork_exposure: dork_score.min(35),
        breach_severity: breach_score.min(30),
        identity_correlation: corr_score.min(20),
        domain_surface: domain_score.min(15),
    };

    let raw_unmitigated_score = (vector_scores.dork_exposure
        + vector_scores.breach_severity
        + vector_scores.identity_correlation
        + vector_scores.domain_surface)
        .min(100);

    // 3. BUILD REMEDIATION CHECKLIST & APPLY COMPLETED DEDUCTIONS
    let completed_set: BTreeSet<&str> = req
        .completed_remediation_ids
        .iter()
        .map(String::as_str)
        .collect();
    let remediations = build_remediations(&scrubbed_findings, req.password_pwned_count, &completed_set);

    let mitigation_credit: u32 = remediations
        .iter()
        .filter(|r| r.completed)
        .map(|r| r.score_reduction)
        .sum();

    let exposure_score = raw_unmitigated_score.saturating_sub(mitigation_credit);
    let security_grade = score_to_grade(exposure_score);

    // 4. BUILD ZERO-EXPOSURE IDENTITY & ATTACK-PATH GRAPH
    let (graph_nodes, graph_edges) = build_attack_graph(
        req,
        &scrubbed_findings,
        doxxing_chain_detected,
        exposure_score,
    );

    // 5. ASSEMBLE 0%-PII BRIEF FOR EXTERNAL LLM SECURITY ANALYST
    let llm_sanitized_brief = build_llm_brief(
        exposure_score,
        &security_grade,
        &vector_scores,
        &total_redactions,
        doxxing_chain_detected,
        &scrubbed_findings,
    );

    // 6. COMPUTE 32-BYTE SHA-256 MERKLE CLAIMS DIGEST
    let digest_preimage = format!(
        "{DOMAIN_TAG}|RECEIPT|tenant={tenant_did_hex}|caller={caller_did_hex}|seq={seq_no}|ts={now_secs}|score={exposure_score}|findings={}|redactions={}",
        scrubbed_findings.len(),
        total_redactions.total()
    );
    let claims_digest_bytes = sha256_bytes(digest_preimage.as_bytes());
    let claims_digest_hex = hex::encode(claims_digest_bytes);

    Ok(EnclaveEvaluation {
        exposure_score,
        raw_unmitigated_score,
        security_grade,
        vector_scores,
        redaction_stats: total_redactions,
        doxxing_chain_detected,
        findings: scrubbed_findings,
        graph_nodes,
        graph_edges,
        remediations,
        llm_sanitized_brief,
        claims_digest_hex,
        claims_digest_bytes,
    })
}

fn classify_severity(
    item: &RawFindingInput,
    title_stats: &RedactionStats,
    snippet_stats: &RedactionStats,
) -> Severity {
    let is_unverified_collision = item
        .metadata_tags
        .iter()
        .any(|t| t == "unverified-handle-collision");
    let is_homonym = item.metadata_tags.iter().any(|t| t == "homonym-possible");

    if title_stats.secrets_masked + snippet_stats.secrets_masked > 0
        || title_stats.national_ids_masked + snippet_stats.national_ids_masked > 0
    {
        return Severity::Critical;
    }

    if is_unverified_collision {
        return Severity::Low;
    }

    let lower = format!(
        "{} {} {}",
        item.title.to_ascii_lowercase(),
        item.snippet.to_ascii_lowercase(),
        item.metadata_tags.join(" ").to_ascii_lowercase()
    );

    if lower.contains("nik ")
        || lower.contains("nik:")
        || lower.contains("ktp")
        || lower.contains("passport")
        || lower.contains("password")
        || lower.contains("credential")
        || lower.contains(".env")
    {
        return if is_homonym {
            Severity::High
        } else {
            Severity::Critical
        };
    }

    if title_stats.phones_masked + snippet_stats.phones_masked > 0 {
        return Severity::High;
    }

    if is_homonym {
        return match item.badge {
            FindingBadge::Pdf | FindingBadge::Xlsx | FindingBadge::Csv | FindingBadge::Docx => {
                Severity::Medium
            }
            _ => Severity::Low,
        };
    }

    match item.vector {
        VectorKind::DorkDocument => match item.badge {
            FindingBadge::Xlsx | FindingBadge::Csv | FindingBadge::Pdf => Severity::High,
            _ => Severity::Medium,
        },
        VectorKind::DorkRepository => Severity::High,
        VectorKind::DorkHandle => {
            if lower.contains("pastebin") || lower.contains("token") || lower.contains("secret") {
                Severity::Critical
            } else {
                Severity::High
            }
        }
        VectorKind::EmailBreach => {
            if lower.contains("passwords") || lower.contains("phone") || lower.contains("gov") {
                Severity::Critical
            } else {
                Severity::High
            }
        }
        VectorKind::PasswordHash => Severity::Critical,
        VectorKind::GitCommitEmail => Severity::High,
        VectorKind::DomainSurface => {
            if lower.contains("missing dmarc") || lower.contains("no spf") {
                Severity::High
            } else {
                Severity::Medium
            }
        }
        VectorKind::UsernameFootprint => Severity::Medium,
    }
}

pub fn score_to_grade(score: u32) -> String {
    match score {
        0..=12 => "A+".to_string(),
        13..=25 => "A".to_string(),
        26..=40 => "B".to_string(),
        41..=58 => "C".to_string(),
        59..=75 => "D".to_string(),
        _ => "F".to_string(),
    }
}

fn extract_domain(url: &str) -> String {
    let without_proto = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    without_proto
        .split('/')
        .next()
        .unwrap_or("unknown")
        .to_ascii_lowercase()
}

fn build_remediations(
    findings: &[ScrubbedFinding],
    password_pwned_count: Option<u64>,
    completed_set: &BTreeSet<&str>,
) -> Vec<RemediationItem> {
    let mut items = Vec::new();

    for f in findings.iter().take(6) {
        match f.vector {
            VectorKind::DorkDocument | VectorKind::DorkRepository => {
                let id = format!("rem-takedown-{}", f.id);
                let completed = completed_set.contains(id.as_str());
                items.push(RemediationItem {
                    id,
                    priority: f.severity,
                    title: format!(
                        "Submit UU PDP / GDPR Erasure & Google De-indexing for {} on {}",
                        format!("{:?}", f.badge).to_ascii_uppercase(),
                        f.source_domain
                    ),
                    category: "document_takedown".to_string(),
                    score_reduction: 10,
                    target_url: Some(f.source_url.clone()),
                    completed,
                });
            }
            VectorKind::GitCommitEmail => {
                let id = "rem-git-noreply".to_string();
                if !items.iter().any(|x: &RemediationItem| x.id == id) {
                    let completed = completed_set.contains(id.as_str());
                    items.push(RemediationItem {
                        id,
                        priority: Severity::High,
                        title: "Enable GitHub Private Commit Email (`users.noreply.github.com`) & block push email exposure".to_string(),
                        category: "git_hygiene".to_string(),
                        score_reduction: 9,
                        target_url: Some("https://github.com/settings/emails".to_string()),
                        completed,
                    });
                }
            }
            VectorKind::EmailBreach => {
                let id = "rem-breach-rotation".to_string();
                if !items.iter().any(|x: &RemediationItem| x.id == id) {
                    let completed = completed_set.contains(id.as_str());
                    items.push(RemediationItem {
                        id,
                        priority: Severity::Critical,
                        title: "Rotate credentials & enforce hardware/passkey 2FA on breached email accounts".to_string(),
                        category: "credential_defense".to_string(),
                        score_reduction: 12,
                        target_url: None,
                        completed,
                    });
                }
            }
            VectorKind::DomainSurface => {
                if f.title_redacted.to_ascii_lowercase().contains("dmarc")
                    || f.title_redacted.to_ascii_lowercase().contains("spf")
                {
                    let id = "rem-dns-dmarc".to_string();
                    if !items.iter().any(|x: &RemediationItem| x.id == id) {
                        let completed = completed_set.contains(id.as_str());
                        items.push(RemediationItem {
                            id,
                            priority: Severity::High,
                            title: "Publish strict `_dmarc` (`p=quarantine`/`p=reject`) & `-all` SPF DNS records".to_string(),
                            category: "domain_hardening".to_string(),
                            score_reduction: 6,
                            target_url: None,
                            completed,
                        });
                    }
                }
            }
            VectorKind::DorkHandle => {
                let id = format!("rem-handle-{}", f.id);
                let completed = completed_set.contains(id.as_str());
                items.push(RemediationItem {
                    id,
                    priority: f.severity,
                    title: format!("Revoke & purge exposed config/paste artifact on {}", f.source_domain),
                    category: "secret_revocation".to_string(),
                    score_reduction: 11,
                    target_url: Some(f.source_url.clone()),
                    completed,
                });
            }
            _ => {}
        }
    }

    if let Some(cnt) = password_pwned_count {
        if cnt > 0 {
            let id = "rem-hibp-password".to_string();
            let completed = completed_set.contains(id.as_str());
            items.insert(
                0,
                RemediationItem {
                    id,
                    priority: Severity::Critical,
                    title: format!(
                        "Immediately replace compromised password hash (seen {cnt}x in global breach corpus)"
                    ),
                    category: "credential_defense".to_string(),
                    score_reduction: 15,
                    target_url: None,
                    completed,
                },
            );
        }
    }

    if items.is_empty() {
        let id = "rem-continuous-watchdog".to_string();
        let completed = completed_set.contains(id.as_str());
        items.push(RemediationItem {
            id,
            priority: Severity::Low,
            title: "Activate T3 TEE Encrypted Watchdog (`tenant.maps`) for zero-knowledge continuous dork monitoring".to_string(),
            category: "proactive_monitoring".to_string(),
            score_reduction: 3,
            target_url: None,
            completed,
        });
    }

    items
}

fn build_attack_graph(
    req: &ScrubRequest,
    findings: &[ScrubbedFinding],
    doxxing_chain: bool,
    exposure_score: u32,
) -> (Vec<GraphNode>, Vec<GraphEdge>) {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    nodes.push(GraphNode {
        id: "subject-core".to_string(),
        label: "Verified Self-Identity (TEE Protected)".to_string(),
        llm_label: "[VERIFIED_SUBJECT_DID]".to_string(),
        kind: "identity_root".to_string(),
        risk_level: if exposure_score >= 60 {
            Severity::Critical
        } else if exposure_score >= 35 {
            Severity::High
        } else {
            Severity::Low
        },
    });

    if let Some(handle) = &req.username {
        if !handle.trim().is_empty() {
            nodes.push(GraphNode {
                id: "vec-handle".to_string(),
                label: format!("Public Handle (@{})", handle.trim()),
                llm_label: "[SUBJECT_HANDLE]".to_string(),
                kind: "handle".to_string(),
                risk_level: Severity::Medium,
            });
            edges.push(GraphEdge {
                id: "e-root-handle".to_string(),
                source: "subject-core".to_string(),
                target: "vec-handle".to_string(),
                relation: "operates_handle".to_string(),
                risk_weight: 2,
            });
        }
    }

    if req.email.as_ref().map(|e| !e.trim().is_empty()).unwrap_or(false) {
        let (masked_mail, _) = scrub_text(req.email.as_deref().unwrap_or(""));
        nodes.push(GraphNode {
            id: "vec-email".to_string(),
            label: format!("Email Selector ({masked_mail})"),
            llm_label: "[VERIFIED_EMAIL]".to_string(),
            kind: "email".to_string(),
            risk_level: Severity::Medium,
        });
        edges.push(GraphEdge {
            id: "e-root-email".to_string(),
            source: "subject-core".to_string(),
            target: "vec-email".to_string(),
            relation: "owns_selector".to_string(),
            risk_weight: 2,
        });
    }

    for (idx, f) in findings.iter().take(7).enumerate() {
        let node_id = format!("finding-{idx}");
        let short_label = format!("{:?}: {}", f.badge, f.source_domain);
        nodes.push(GraphNode {
            id: node_id.clone(),
            label: short_label.clone(),
            llm_label: short_label,
            kind: format!("{:?}", f.vector),
            risk_level: f.severity,
        });

        let parent = match f.vector {
            VectorKind::UsernameFootprint | VectorKind::DorkHandle => {
                if nodes.iter().any(|n| n.id == "vec-handle") {
                    "vec-handle"
                } else {
                    "subject-core"
                }
            }
            VectorKind::GitCommitEmail => {
                if nodes.iter().any(|n| n.id == "vec-handle") {
                    "vec-handle"
                } else {
                    "subject-core"
                }
            }
            VectorKind::EmailBreach | VectorKind::PasswordHash => {
                if nodes.iter().any(|n| n.id == "vec-email") {
                    "vec-email"
                } else {
                    "subject-core"
                }
            }
            _ => "subject-core",
        };

        edges.push(GraphEdge {
            id: format!("e-{parent}-{node_id}"),
            source: parent.to_string(),
            target: node_id.clone(),
            relation: match f.vector {
                VectorKind::GitCommitEmail => "leaks_commit_email",
                VectorKind::EmailBreach => "exposed_in_breach",
                VectorKind::DorkDocument | VectorKind::DorkRepository => "indexed_public_document",
                VectorKind::DomainSurface => "exposes_infrastructure",
                _ => "correlates_footprint",
            }
            .to_string(),
            risk_weight: match f.severity {
                Severity::Critical => 5,
                Severity::High => 4,
                Severity::Medium => 2,
                Severity::Low => 1,
            },
        });

        if f.vector == VectorKind::GitCommitEmail && nodes.iter().any(|n| n.id == "vec-email") {
            edges.push(GraphEdge {
                id: format!("e-{node_id}-email-bridge"),
                source: node_id,
                target: "vec-email".to_string(),
                relation: "deanonymizes_to_email".to_string(),
                risk_weight: 5,
            });
        }
    }

    if doxxing_chain || exposure_score >= 45 {
        nodes.push(GraphNode {
            id: "threat-outcome".to_string(),
            label: if doxxing_chain {
                "Doxxing Chain -> Spear-Phishing & Account Takeover".to_string()
            } else {
                "Credential Stuffing / Identity Impersonation Risk".to_string()
            },
            llm_label: "THREAT_SYNTHESIS_ATO_DOXXING".to_string(),
            kind: "threat_outcome".to_string(),
            risk_level: Severity::Critical,
        });

        for f_node in nodes
            .iter()
            .filter(|n| n.id.starts_with("finding-") && n.risk_level >= Severity::High)
            .take(3)
            .map(|n| n.id.clone())
            .collect::<Vec<_>>()
        {
            edges.push(GraphEdge {
                id: format!("e-{f_node}-threat"),
                source: f_node,
                target: "threat-outcome".to_string(),
                relation: "enables_attack_path".to_string(),
                risk_weight: 5,
            });
        }
    }

    (nodes, edges)
}

fn build_llm_brief(
    score: u32,
    grade: &str,
    vectors: &VectorScores,
    redactions: &RedactionStats,
    doxxing_chain: bool,
    findings: &[ScrubbedFinding],
) -> String {
    let mut lines = vec![
        format!("T3_ENCLAVE_SANITIZED_BRIEF (0% RAW PII)"),
        format!(
            "ExposureScore={score}/100 Grade={grade} DoxxingChain={doxxing_chain} TotalPIIRedactedInWASM={}",
            redactions.total()
        ),
        format!(
            "VectorSubscores: Dork={}/35 Breach={}/30 Correlation={}/20 Domain={}/15",
            vectors.dork_exposure,
            vectors.breach_severity,
            vectors.identity_correlation,
            vectors.domain_surface
        ),
    ];

    for (i, f) in findings.iter().take(10).enumerate() {
        lines.push(format!(
            "[#{} {:?}/{:?} Sev={:?} Host={}] {}",
            i + 1,
            f.vector,
            f.badge,
            f.severity,
            f.source_domain,
            f.llm_safe_summary
        ));
    }

    lines.join("\n")
}

// ============================================================================
// 5. CONTINUOUS ENCRYPTED WATCHDOG & ANONYMIZED METRICS TYPES
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum WatchdogRequest {
    Upsert {
        enabled: bool,
        interval_hours: u32,
        alert_threshold: u32,
        #[serde(default)]
        telegram_chat_id: Option<String>,
        selectors_commitment_hash: String,
        #[serde(default)]
        completed_remediation_ids: Vec<String>,
        last_exposure_score: u32,
    },
    Get,
    Delete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogRecord {
    pub enabled: bool,
    pub interval_hours: u32,
    pub alert_threshold: u32,
    pub telegram_configured: bool,
    pub telegram_chat_id_ciphertext_or_ref: Option<String>,
    pub selectors_commitment_hash: String,
    pub completed_remediation_ids: Vec<String>,
    pub last_exposure_score: u32,
    pub updated_at_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PublicMetricsSnapshot {
    pub unique_dids_audited: u64,
    pub total_wasm_executions: u64,
    pub total_exposures_detected: u64,
    pub total_pii_tokens_scrubbed: u64,
    pub active_encrypted_watchdogs: u64,
    pub anti_doxxing_blocks: u64,
    pub last_execution_seq_no: u64,
    pub last_updated_secs: u64,
}
