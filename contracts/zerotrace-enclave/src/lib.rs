//! ZeroTrace T3N Confidential Self-OSINT TEE Contract (`z:<tid>:zerotrace-enclave`)
//!
//! Provisioned private tenant maps (`tenant.maps`):
//! - `z:<tid>:zerotrace_grants`: `hex(caller_did)` -> verified self-ownership commitment JSON
//! - `z:<tid>:zerotrace_challenges`: `hex(caller_did)` -> ephemeral OTP challenge commitment (deleted on verify)
//! - `z:<tid>:zerotrace_watchdog`: `hex(caller_did)` -> self-owned encrypted watchdog & remediation state
//! - `z:<tid>:zerotrace_metrics`: aggregate 0%-PII adoption counters for DoraHacks judges

extern crate alloc;

pub mod logic;

#[cfg(target_arch = "wasm32")]
mod guest {
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;

    use serde_json::json;

    use super::logic::{
        self, EnclaveError, OwnershipGrantRecord, OwnershipRequest, PublicMetricsSnapshot,
        ScrubRequest, StoredOtpChallenge, WatchdogRecord, WatchdogRequest,
    };

    wit_bindgen::generate!({
        world: "zerotrace-enclave",
        path: "wit",
        generate_all,
    });

    use exports::z::zerotrace_enclave::contracts::{GenericInput, Guest};
    use host::interfaces::{kv_store, logging};
    use host::tenant::tenant_context;

    fn map_name(tail: &str) -> String {
        format!("z:{}:{}", hex::encode(tenant_context::tenant_did()), tail)
    }

    fn require_input(req: &GenericInput) -> Result<&[u8], String> {
        req.input
            .as_deref()
            .ok_or_else(|| EnclaveError::InvalidInput("missing input payload".to_string()).to_string())
    }

    fn reply(value: serde_json::Value) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&value).map_err(|e| e.to_string())
    }

    fn load_metrics() -> Result<PublicMetricsSnapshot, String> {
        let map = map_name(logic::METRICS_MAP_TAIL);
        match kv_store::get(&map, b"aggregate_v1")? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|_| EnclaveError::CorruptState.to_string()),
            None => Ok(PublicMetricsSnapshot::default()),
        }
    }

    fn save_metrics(m: &PublicMetricsSnapshot) -> Result<(), String> {
        let map = map_name(logic::METRICS_MAP_TAIL);
        let bytes = serde_json::to_vec(m).map_err(|e| e.to_string())?;
        kv_store::put(&map, b"aggregate_v1", &bytes)
    }

    fn record_unique_did(caller_did_hex: &str, metrics: &mut PublicMetricsSnapshot) -> Result<(), String> {
        let map = map_name(logic::METRICS_MAP_TAIL);
        let anonymized_did_marker = format!(
            "did_seen:{}",
            &logic::sha256_hex(format!("DID_METRIC|{caller_did_hex}").as_bytes())[..24]
        );
        if kv_store::get(&map, anonymized_did_marker.as_bytes())?.is_none() {
            kv_store::put(&map, anonymized_did_marker.as_bytes(), b"1")?;
            metrics.unique_dids_audited = metrics.unique_dids_audited.saturating_add(1);
        }
        Ok(())
    }

    struct Component;

    impl Guest for Component {
        fn verify_ownership(req: GenericInput) -> Result<Vec<u8>, String> {
            let caller_key = logic::self_only_key(
                tenant_context::calling_user_did().as_deref(),
                tenant_context::is_delegated(),
            )
            .map_err(|e| e.to_string())?;
            let caller_did_hex = String::from_utf8_lossy(&caller_key).into_owned();
            let tenant_did_hex = hex::encode(tenant_context::tenant_did());
            let now_secs = tenant_context::cluster_timestamp_secs();
            let seq_no = tenant_context::seq_no();

            let parsed: OwnershipRequest = serde_json::from_slice(require_input(&req)?)
                .map_err(|e| EnclaveError::InvalidInput(format!("malformed request ({}:{})", e.line(), e.column())).to_string())?;

            let challenges_map = map_name(logic::CHALLENGES_MAP_TAIL);
            let grants_map = map_name(logic::GRANTS_MAP_TAIL);

            match parsed {
                OwnershipRequest::IssueOtpChallenge {
                    full_name,
                    email,
                    otp_code,
                    ttl_secs,
                } => {
                    let challenge = logic::build_otp_challenge(
                        &caller_did_hex,
                        &full_name,
                        &email,
                        &otp_code,
                        now_secs,
                        ttl_secs.unwrap_or(600),
                    )
                    .map_err(|e| e.to_string())?;

                    let bytes = serde_json::to_vec(&challenge).map_err(|e| e.to_string())?;
                    kv_store::put(&challenges_map, &caller_key, &bytes)?;
                    logging::info("zerotrace: OTP ownership challenge committed in enclave")?;

                    reply(json!({
                        "status": "challenge_committed",
                        "expires_at_secs": challenge.expires_at_secs,
                        "tenant_did": format!("did:t3n:{tenant_did_hex}"),
                        "seq_no": seq_no,
                        "custom": {
                            "zerotrace_op": "issue_otp_challenge"
                        }
                    }))
                }
                OwnershipRequest::VerifyOtp {
                    full_name,
                    email,
                    otp_code,
                } => {
                    let stored_bytes = kv_store::get(&challenges_map, &caller_key)?
                        .ok_or_else(|| EnclaveError::ChallengeNotFound.to_string())?;
                    let stored: StoredOtpChallenge = serde_json::from_slice(&stored_bytes)
                        .map_err(|_| EnclaveError::CorruptState.to_string())?;

                    let grant = logic::verify_otp_challenge(
                        &caller_did_hex,
                        &stored,
                        &full_name,
                        &email,
                        &otp_code,
                        now_secs,
                    )
                    .map_err(|e| e.to_string())?;

                    // Immediately destroy challenge commitment from enclave KV storage
                    let _ = kv_store::delete(&challenges_map, &caller_key)?;

                    let grant_bytes = serde_json::to_vec(&grant).map_err(|e| e.to_string())?;
                    kv_store::put(&grants_map, &caller_key, &grant_bytes)?;

                    let digest = logic::sha256_bytes(grant.grant_hash.as_bytes());
                    kv_store::set_claims_digest(&digest)?;

                    logging::audit(&logging::AuditEvent {
                        action: "zerotrace.verify_ownership".to_string(),
                        target: grant.grant_hash[..16].to_string(),
                        outcome: "verified_otp_destroyed".to_string(),
                        details: Some("raw OTP purged in WASM enclave".to_string()),
                    })?;

                    reply(json!({
                        "verified": true,
                        "ownership_grant_hash": grant.grant_hash,
                        "verification_method": grant.verification_method,
                        "expires_at_secs": grant.expires_at_secs,
                        "claims_digest_sha256": hex::encode(digest),
                        "tenant_did": format!("did:t3n:{tenant_did_hex}"),
                        "seq_no": seq_no,
                        "custom": {
                            "zerotrace_op": "verify_otp",
                            "verified": "true"
                        }
                    }))
                }
                OwnershipRequest::VerifyOauthProfile {
                    full_name,
                    email,
                    provider,
                    verified_token_ephemeral,
                } => {
                    let grant = logic::verify_oauth_ephemeral(
                        &caller_did_hex,
                        &full_name,
                        &email,
                        &provider,
                        &verified_token_ephemeral,
                        now_secs,
                    )
                    .map_err(|e| e.to_string())?;

                    let grant_bytes = serde_json::to_vec(&grant).map_err(|e| e.to_string())?;
                    kv_store::put(&grants_map, &caller_key, &grant_bytes)?;

                    let digest = logic::sha256_bytes(grant.grant_hash.as_bytes());
                    kv_store::set_claims_digest(&digest)?;

                    logging::audit(&logging::AuditEvent {
                        action: "zerotrace.verify_ownership".to_string(),
                        target: grant.grant_hash[..16].to_string(),
                        outcome: "verified_oauth_ephemeral_purged".to_string(),
                        details: None,
                    })?;

                    reply(json!({
                        "verified": true,
                        "ownership_grant_hash": grant.grant_hash,
                        "verification_method": grant.verification_method,
                        "expires_at_secs": grant.expires_at_secs,
                        "claims_digest_sha256": hex::encode(digest),
                        "tenant_did": format!("did:t3n:{tenant_did_hex}"),
                        "seq_no": seq_no,
                        "custom": {
                            "zerotrace_op": "verify_oauth",
                            "verified": "true"
                        }
                    }))
                }
                OwnershipRequest::CheckStatus { full_name, email } => {
                    let expected =
                        logic::compute_ownership_grant_hash(&caller_did_hex, &full_name, &email);
                    let active = match kv_store::get(&grants_map, &caller_key)? {
                        Some(b) => serde_json::from_slice::<OwnershipGrantRecord>(&b)
                            .map(|g| g.grant_hash == expected && now_secs <= g.expires_at_secs)
                            .unwrap_or(false),
                        None => false,
                    };
                    reply(json!({
                        "verified": active,
                        "expected_grant_prefix": &expected[..12],
                        "custom": {
                            "zerotrace_op": "check_ownership",
                            "verified": active.to_string()
                        }
                    }))
                }
            }
        }

        fn scrub_and_score(req: GenericInput) -> Result<Vec<u8>, String> {
            let caller_raw = tenant_context::calling_user_did();
            let caller_did_hex = caller_raw
                .as_deref()
                .map(hex::encode)
                .unwrap_or_else(|| hex::encode(tenant_context::tenant_did()));
            let tenant_did_hex = hex::encode(tenant_context::tenant_did());
            let now_secs = tenant_context::cluster_timestamp_secs();
            let seq_no = tenant_context::seq_no();
            let contract_id = tenant_context::contract_id();

            let scrub_req: ScrubRequest = serde_json::from_slice(require_input(&req)?)
                .map_err(|e| EnclaveError::InvalidInput(format!("invalid scrub payload ({}:{})", e.line(), e.column())).to_string())?;

            let grants_map = map_name(logic::GRANTS_MAP_TAIL);
            let stored_grant = match kv_store::get(&grants_map, caller_did_hex.as_bytes())? {
                Some(bytes) => serde_json::from_slice::<OwnershipGrantRecord>(&bytes).ok(),
                None => None,
            };

            let mut metrics = load_metrics()?;

            let eval = match logic::evaluate_and_scrub(
                &caller_did_hex,
                &tenant_did_hex,
                seq_no,
                now_secs,
                stored_grant.as_ref(),
                &scrub_req,
            ) {
                Ok(ev) => ev,
                Err(EnclaveError::AntiDoxxingViolation(reason)) => {
                    metrics.anti_doxxing_blocks = metrics.anti_doxxing_blocks.saturating_add(1);
                    metrics.total_wasm_executions = metrics.total_wasm_executions.saturating_add(1);
                    metrics.last_execution_seq_no = seq_no;
                    metrics.last_updated_secs = now_secs;
                    let _ = save_metrics(&metrics);
                    return Err(format!("ANTI_DOXXING_VIOLATION: {reason}"));
                }
                Err(other) => return Err(other.to_string()),
            };

            // Anchor 32-byte SHA-256 claims digest in the CCF Merkle leaf
            kv_store::set_claims_digest(&eval.claims_digest_bytes)?;

            // Update 0%-PII enclave telemetry
            record_unique_did(&caller_did_hex, &mut metrics)?;
            metrics.total_wasm_executions = metrics.total_wasm_executions.saturating_add(1);
            metrics.total_exposures_detected = metrics
                .total_exposures_detected
                .saturating_add(eval.findings.len() as u64);
            metrics.total_pii_tokens_scrubbed = metrics
                .total_pii_tokens_scrubbed
                .saturating_add(u64::from(eval.redaction_stats.total()));
            metrics.last_execution_seq_no = seq_no;
            metrics.last_updated_secs = now_secs;
            save_metrics(&metrics)?;

            logging::info("zerotrace: OSINT findings scrubbed & scored inside WASM enclave")?;

            reply(json!({
                "evaluation": eval,
                "receipt": {
                    "enclave_mode": "t3n_hardware_tee_wasm32_wasip2",
                    "tenant_did": format!("did:t3n:{tenant_did_hex}"),
                    "caller_did_commitment": &logic::sha256_hex(caller_did_hex.as_bytes())[..24],
                    "contract_id": contract_id,
                    "seq_no": seq_no,
                    "timestamp_secs": now_secs,
                    "claims_digest_sha256": eval.claims_digest_hex,
                },
                "custom": {
                    "zerotrace_op": "scrub_and_score",
                    "grade": eval.security_grade,
                    "findings": eval.findings.len().to_string(),
                    "pii_redacted": eval.redaction_stats.total().to_string(),
                }
            }))
        }

        fn manage_watchdog(req: GenericInput) -> Result<Vec<u8>, String> {
            let caller_key = logic::self_only_key(
                tenant_context::calling_user_did().as_deref(),
                tenant_context::is_delegated(),
            )
            .map_err(|e| e.to_string())?;
            let now_secs = tenant_context::cluster_timestamp_secs();
            let seq_no = tenant_context::seq_no();
            let watchdog_map = map_name(logic::WATCHDOG_MAP_TAIL);

            let parsed: WatchdogRequest = serde_json::from_slice(require_input(&req)?)
                .map_err(|e| EnclaveError::InvalidInput(e.to_string()).to_string())?;

            match parsed {
                WatchdogRequest::Upsert {
                    enabled,
                    interval_hours,
                    alert_threshold,
                    telegram_chat_id,
                    selectors_commitment_hash,
                    completed_remediation_ids,
                    last_exposure_score,
                } => {
                    let existed = kv_store::get(&watchdog_map, &caller_key)?.is_some();
                    let record = WatchdogRecord {
                        enabled,
                        interval_hours: interval_hours.clamp(1, 168),
                        alert_threshold: alert_threshold.min(100),
                        telegram_configured: telegram_chat_id
                            .as_ref()
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false),
                        telegram_chat_id_ciphertext_or_ref: telegram_chat_id,
                        selectors_commitment_hash,
                        completed_remediation_ids,
                        last_exposure_score,
                        updated_at_secs: now_secs,
                    };
                    let bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
                    kv_store::put(&watchdog_map, &caller_key, &bytes)?;

                    let mut metrics = load_metrics()?;
                    if enabled && !existed {
                        metrics.active_encrypted_watchdogs =
                            metrics.active_encrypted_watchdogs.saturating_add(1);
                    } else if !enabled && existed {
                        metrics.active_encrypted_watchdogs =
                            metrics.active_encrypted_watchdogs.saturating_sub(1);
                    }
                    metrics.total_wasm_executions = metrics.total_wasm_executions.saturating_add(1);
                    metrics.last_execution_seq_no = seq_no;
                    metrics.last_updated_secs = now_secs;
                    save_metrics(&metrics)?;

                    reply(json!({
                        "saved": true,
                        "map_namespace": watchdog_map,
                        "seq_no": seq_no,
                        "watchdog": {
                            "enabled": record.enabled,
                            "interval_hours": record.interval_hours,
                            "alert_threshold": record.alert_threshold,
                            "telegram_configured": record.telegram_configured,
                            "completed_remediation_ids": record.completed_remediation_ids,
                            "updated_at_secs": record.updated_at_secs,
                        },
                        "custom": {
                            "zerotrace_op": "watchdog_upsert",
                            "enabled": enabled.to_string()
                        }
                    }))
                }
                WatchdogRequest::Get => {
                    let maybe = kv_store::get(&watchdog_map, &caller_key)?;
                    let record = match maybe {
                        Some(b) => Some(
                            serde_json::from_slice::<WatchdogRecord>(&b)
                                .map_err(|_| EnclaveError::CorruptState.to_string())?,
                        ),
                        None => None,
                    };
                    reply(json!({
                        "found": record.is_some(),
                        "map_namespace": watchdog_map,
                        "watchdog": record,
                        "custom": { "zerotrace_op": "watchdog_get" }
                    }))
                }
                WatchdogRequest::Delete => {
                    let deleted = kv_store::delete(&watchdog_map, &caller_key)?;
                    if deleted {
                        let mut metrics = load_metrics()?;
                        metrics.active_encrypted_watchdogs =
                            metrics.active_encrypted_watchdogs.saturating_sub(1);
                        metrics.total_wasm_executions =
                            metrics.total_wasm_executions.saturating_add(1);
                        save_metrics(&metrics)?;
                    }
                    reply(json!({
                        "deleted": deleted,
                        "custom": { "zerotrace_op": "watchdog_delete" }
                    }))
                }
            }
        }

        fn get_public_metrics(_req: GenericInput) -> Result<Vec<u8>, String> {
            let metrics = load_metrics()?;
            let tenant_did_hex = hex::encode(tenant_context::tenant_did());
            reply(json!({
                "tenant_did": format!("did:t3n:{tenant_did_hex}"),
                "metrics": metrics,
                "custom": { "zerotrace_op": "get_public_metrics" }
            }))
        }
    }

    export!(Component);
}
