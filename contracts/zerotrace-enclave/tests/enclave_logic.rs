use zerotrace_enclave::logic::{
    anonymize_for_llm, build_otp_challenge, compute_ownership_grant_hash, evaluate_and_scrub,
    hibp_kanonymity_pair, scrub_text, verify_otp_challenge, EnclaveError, FindingBadge,
    RawFindingInput, RedactionStats, ScrubRequest, Severity, VectorKind,
};

#[test]
fn test_pii_scrubbing_nik_phone_email_and_secrets() {
    let sample = "Daftar Peserta SK: Budi Santoso | NIK: 3273012405990008 | HP: 0813-8899-7756 | Email: budi.santoso@kampus.ac.id | Token: ghp_1234567890abcdefABCDEF9z";
    let (redacted, stats) = scrub_text(sample);

    assert!(!redacted.contains("3273012405990008"));
    assert!(redacted.contains("3273-****-****-**08"));

    assert!(!redacted.contains("0813-8899-7756"));
    assert!(redacted.contains("0813-****-**56"));

    assert!(!redacted.contains("budi.santoso@kampus.ac.id"));
    assert!(redacted.contains("bu***@kampus.ac.id"));

    assert!(!redacted.contains("1234567890abcdefABCDEF"));
    assert!(redacted.contains("ghp_****...**9z"));

    assert_eq!(stats.national_ids_masked, 1);
    assert_eq!(stats.phones_masked, 1);
    assert_eq!(stats.emails_masked, 1);
    assert_eq!(stats.secrets_masked, 1);

    let mut llm_stats = RedactionStats::default();
    let llm_safe = anonymize_for_llm(
        &redacted,
        Some("Budi Santoso"),
        Some("budi.santoso@kampus.ac.id"),
        Some("budidev"),
        &mut llm_stats,
    );
    assert!(!llm_safe.to_ascii_lowercase().contains("budi"));
    assert!(!llm_safe.to_ascii_lowercase().contains("santoso"));
    assert!(llm_safe.contains("[VERIFIED_SUBJECT]"));
}

#[test]
fn test_anti_doxxing_gate_rejects_unverified_full_name_dork() {
    let req = ScrubRequest {
        full_name: Some("Target Orang Lain".to_string()),
        email: Some("attacker@example.com".to_string()),
        username: None,
        domain: None,
        full_name_dorking_enabled: true,
        ownership_grant_hash: Some("forged_invalid_hash".to_string()),
        password_pwned_count: None,
        completed_remediation_ids: vec![],
        raw_findings: vec![],
    };

    let err = evaluate_and_scrub("aa11bb22", "cc33dd44", 10, 1_700_000_000, None, &req)
        .expect_err("must reject unverified full-name dork");

    assert!(matches!(err, EnclaveError::AntiDoxxingViolation(_)));
}

#[test]
fn test_otp_self_ownership_and_full_evaluation_pipeline() {
    let caller_did = "0102030405060708090a0b0c0d0e0f1011121314";
    let tenant_did = "aabbccddeeff00112233445566778899aabbccdd";
    let now = 1_765_000_000u64;

    let challenge = build_otp_challenge(
        caller_did,
        "Rizky Pratama",
        "rizky.pratama@univ.ac.id",
        "492817",
        now,
        600,
    )
    .unwrap();

    let grant = verify_otp_challenge(
        caller_did,
        &challenge,
        "Rizky Pratama",
        "rizky.pratama@univ.ac.id",
        "492817",
        now + 25,
    )
    .unwrap();

    assert_eq!(
        grant.grant_hash,
        compute_ownership_grant_hash(caller_did, "Rizky Pratama", "rizky.pratama@univ.ac.id")
    );

    let req = ScrubRequest {
        full_name: Some("Rizky Pratama".to_string()),
        email: Some("rizky.pratama@univ.ac.id".to_string()),
        username: Some("rizkysec".to_string()),
        domain: Some("rizky.dev".to_string()),
        full_name_dorking_enabled: true,
        ownership_grant_hash: None,
        password_pwned_count: Some(42),
        completed_remediation_ids: vec![],
        raw_findings: vec![
            RawFindingInput {
                id: "dork-1".to_string(),
                vector: VectorKind::DorkDocument,
                badge: FindingBadge::Pdf,
                title: "Lampiran SK Beasiswa Rizky Pratama.pdf".to_string(),
                source_url: "https://akademik.univ.ac.id/files/sk-2024.pdf".to_string(),
                snippet: "Rizky Pratama NIK 3174051208010004 No HP +6281299887766".to_string(),
                source_label: "Google Dork PDF".to_string(),
                published_date: Some("2024-09-12".to_string()),
                metadata_tags: vec!["filetype:pdf".to_string()],
            },
            RawFindingInput {
                id: "git-1".to_string(),
                vector: VectorKind::GitCommitEmail,
                badge: FindingBadge::Commit,
                title: "Commit patch leaks personal email".to_string(),
                source_url: "https://github.com/rizkysec/dotfiles/commit/12345".to_string(),
                snippet: "From: Rizky Pratama <rizky.pratama@univ.ac.id>".to_string(),
                source_label: "GitHub Commit API".to_string(),
                published_date: None,
                metadata_tags: vec!["commit-patch".to_string()],
            },
        ],
    };

    let eval = evaluate_and_scrub(caller_did, tenant_did, 77, now + 30, Some(&grant), &req).unwrap();
    assert!(eval.exposure_score > 30);
    assert!(eval.doxxing_chain_detected);
    assert_eq!(eval.findings[0].severity, Severity::Critical);
    assert!(eval.findings[0].snippet_redacted.contains("3174-****-****-**04"));
    assert!(eval.findings[0].snippet_redacted.contains("+6281-****-**66"));
    assert!(!eval.llm_sanitized_brief.to_ascii_lowercase().contains("rizky"));
    assert_eq!(eval.claims_digest_hex.len(), 64);
}

#[test]
fn test_hibp_kanonymity_sha1_split() {
    let (prefix, suffix) = hibp_kanonymity_pair("password");
    // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    assert_eq!(prefix, "5BAA6");
    assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
}

#[test]
fn test_anti_false_positive_non_nik_16_digits_ignored() {
    // Random 16-digit article/timestamp ID (invalid province 10, month 30) must NOT trigger NIK false positive
    let non_pii = "Article Reference ID: 1000200030004000 published online";
    let (out, stats) = scrub_text(non_pii);
    assert_eq!(stats.national_ids_masked, 0);
    assert!(out.contains("1000200030004000"));
}
