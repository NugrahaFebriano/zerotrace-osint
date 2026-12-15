/**
 * Deterministic TypeScript mirror of `contracts/zerotrace-enclave/src/logic.rs`
 * paired with AES-256-GCM encrypted disk persistence in `.zerotrace-state/`.
 *
 * Used automatically when `T3N_API_KEY` is not yet configured in `.env.local`
 * so the application executes 100% real OSINT vectors with identical PII scrubbing,
 * Anti-Doxxing self-ownership enforcement, and SHA-256 claims digest generation,
 * while clearly marking `live_t3n_connected: false` in the attestation receipt.
 * Once `T3N_API_KEY` is provided, `t3n-service.ts` routes directly to the live
 * Terminal 3 Network TEE cluster (`z:<tid>:zerotrace-enclave`).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  EnclaveEvaluation,
  GraphEdge,
  GraphNode,
  RawFindingInput,
  RedactionStats,
  RemediationItem,
  ScrubbedFinding,
  Severity,
  VectorScores,
  WatchdogConfigState,
} from "@/types/zerotrace";

const DOMAIN_TAG = "T3N:ZEROTRACE:ENCLAVE:v1";
const STATE_DIR = process.env.VERCEL
  ? path.join(os.tmpdir(), ".zerotrace-state")
  : path.resolve(process.cwd(), ".zerotrace-state");
const STATE_FILE = path.join(STATE_DIR, "enclave-vault.enc.json");
let memoryStoreFallback: LocalEnclaveStore | null = null;

interface StoredChallenge {
  otp_commitment: string;
  subject_name_hash: string;
  subject_email_hash: string;
  expires_at_secs: number;
}

interface StoredGrant {
  grant_hash: string;
  subject_name_hash: string;
  subject_email_hash: string;
  verification_method: string;
  verified_at_secs: number;
  expires_at_secs: number;
}

interface LocalEnclaveStore {
  seq_no: number;
  unique_did_commitments: string[];
  total_wasm_executions: number;
  total_exposures_detected: number;
  total_pii_tokens_scrubbed: number;
  anti_doxxing_blocks: number;
  social_shares_generated: number;
  last_updated_secs: number;
  challenges: Record<string, StoredChallenge>;
  grants: Record<string, StoredGrant>;
  watchdogs: Record<string, WatchdogConfigState>;
}

const DEFAULT_STORE: LocalEnclaveStore = {
  seq_no: 0,
  unique_did_commitments: [],
  total_wasm_executions: 0,
  total_exposures_detected: 0,
  total_pii_tokens_scrubbed: 0,
  anti_doxxing_blocks: 0,
  social_shares_generated: 0,
  last_updated_secs: 0,
  challenges: {},
  grants: {},
  watchdogs: {},
};

function getLocalVaultKey(): Buffer {
  const material =
    process.env.T3N_API_KEY ||
    process.env.ZEROTRACE_LOCAL_SEAL_SECRET ||
    `zerotrace-local-tee-seal:${process.cwd()}`;
  return crypto.createHash("sha256").update(material).digest();
}

export function loadLocalStore(): LocalEnclaveStore {
  try {
    if (!fs.existsSync(STATE_FILE)) {
      return memoryStoreFallback ? structuredClone(memoryStoreFallback) : structuredClone(DEFAULT_STORE);
    }
    const envelope = JSON.parse(fs.readFileSync(STATE_FILE, "utf8")) as {
      iv: string;
      tag: string;
      ciphertext: string;
    };
    const key = getLocalVaultKey();
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      key,
      Buffer.from(envelope.iv, "hex")
    );
    decipher.setAuthTag(Buffer.from(envelope.tag, "hex"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, "hex")),
      decipher.final(),
    ]);
    const loaded = { ...structuredClone(DEFAULT_STORE), ...JSON.parse(decrypted.toString("utf8")) };
    memoryStoreFallback = structuredClone(loaded);
    return loaded;
  } catch {
    return memoryStoreFallback ? structuredClone(memoryStoreFallback) : structuredClone(DEFAULT_STORE);
  }
}

export function saveLocalStore(store: LocalEnclaveStore): void {
  memoryStoreFallback = structuredClone(store);
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true });
    const key = getLocalVaultKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const plain = Buffer.from(JSON.stringify(store), "utf8");
    const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();
    fs.writeFileSync(
      STATE_FILE,
      JSON.stringify({
        iv: iv.toString("hex"),
        tag: tag.toString("hex"),
        ciphertext: ciphertext.toString("hex"),
      }),
      "utf8"
    );
  } catch {
    // On read-only serverless filesystems, state stays in memory and live T3N tenant.maps
  }
}

export function inspectCompiledWasmArtifact(): {
  exists: boolean;
  sha256: string;
  sizeBytes: number;
  path: string;
} {
  const candidates = [
    path.resolve(
      process.cwd(),
      "contracts/zerotrace-enclave/target/wasm32-wasip2/release/zerotrace_enclave.wasm"
    ),
    path.resolve(
      process.cwd(),
      "contracts/zerotrace-enclave/artifacts/zerotrace_enclave.wasm"
    ),
  ];
  const wasmPath =
    candidates.find((p) => fs.existsSync(/*turbopackIgnore: true*/ p)) || candidates[1];
  if (!fs.existsSync(/*turbopackIgnore: true*/ wasmPath)) {
    return {
      exists: false,
      sha256: "wasm_not_built_run_npm_run_t3_build_wasm",
      sizeBytes: 0,
      path: wasmPath,
    };
  }
  const buf = fs.readFileSync(/*turbopackIgnore: true*/ wasmPath);
  return {
    exists: true,
    sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    sizeBytes: buf.length,
    path: wasmPath,
  };
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function normalizeIdentity(raw: string): string {
  return raw.trim().split(/\s+/).join(" ").toLowerCase();
}

export function normalizeDidHex(did: string): string {
  const stripped = did.trim().toLowerCase().replace(/^did:t3n:/, "").replace(/^0x/, "");
  if (/^[0-9a-f]{40}$/.test(stripped)) return stripped;
  return sha256Hex(did.trim().toLowerCase()).slice(0, 40);
}

export function computeOwnershipGrantHash(
  callerDid: string,
  fullName: string,
  email: string
): string {
  const callerHex = normalizeDidHex(callerDid);
  const normName = normalizeIdentity(fullName);
  const normEmail = normalizeIdentity(email);
  return sha256Hex(`${DOMAIN_TAG}|GRANT|${callerHex}|${normName}|${normEmail}`);
}

export function computeOtpCommitment(
  callerDid: string,
  email: string,
  otpCode: string
): string {
  const callerHex = normalizeDidHex(callerDid);
  const normEmail = normalizeIdentity(email);
  return sha256Hex(`${DOMAIN_TAG}|OTP|${callerHex}|${normEmail}|${otpCode.trim()}`);
}

function isValidIndonesianNikOrLuhnCard(digits: string): boolean {
  if (digits.length !== 16 || /^(\d)\1{15}$/.test(digits)) return false;

  // 1. Dukcapil Indonesian NIK structural validation
  const prov = Number(digits.slice(0, 2));
  const kab = Number(digits.slice(2, 4));
  const kec = Number(digits.slice(4, 6));
  const dd = Number(digits.slice(6, 8));
  const mm = Number(digits.slice(8, 10));
  const seq = Number(digits.slice(12, 16));

  const validProv =
    (prov >= 11 && prov <= 19) ||
    prov === 21 ||
    (prov >= 31 && prov <= 36) ||
    (prov >= 51 && prov <= 53) ||
    (prov >= 61 && prov <= 65) ||
    (prov >= 71 && prov <= 76) ||
    prov === 81 ||
    prov === 82 ||
    (prov >= 91 && prov <= 96);
  const validDay = (dd >= 1 && dd <= 31) || (dd >= 41 && dd <= 71);
  const validMonth = mm >= 1 && mm <= 12;

  if (validProv && kab > 0 && kec > 0 && validDay && validMonth && seq > 0) {
    return true;
  }

  // 2. Payment card Luhn checksum (major IIN prefixes 3, 4, 5, 6)
  if (["3", "4", "5", "6"].includes(digits[0])) {
    let sum = 0;
    for (let i = 0; i < 16; i++) {
      let n = Number(digits[15 - i]);
      if (i % 2 === 1) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
    }
    if (sum % 10 === 0) return true;
  }

  return false;
}

export function scrubTextInEnclave(text: string): {
  redacted: string;
  stats: RedactionStats;
} {
  const stats: RedactionStats = {
    national_ids_masked: 0,
    phones_masked: 0,
    emails_masked: 0,
    secrets_masked: 0,
    subject_names_tokenized: 0,
  };

  let out = text;

  // 1. Secrets & API tokens
  out = out.replace(
    /\b(ghp_|github_pat_|gho_|sk-proj-|sk-live-|sk-|AKIA|AIza|xoxb-|xoxp-|glpat-)([A-Za-z0-9_-]{8,})/g,
    (_m, prefix: string, rest: string) => {
      stats.secrets_masked += 1;
      return `${prefix}****...**${rest.slice(-2)}`;
    }
  );

  // 2. Emails
  out = out.replace(
    /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g,
    (_m, local: string, domain: string) => {
      stats.emails_masked += 1;
      return `${local.slice(0, 2)}***@${domain}`;
    }
  );

  // 3. 16-digit Indonesian NIK (Dukcapil structure) or Luhn-valid Card numbers (rejects random 16-digit IDs!)
  out = out.replace(/(?<![A-Za-z0-9/=_])(\d{16})(?![A-Za-z0-9])/g, (full, digits: string) => {
    if (!isValidIndonesianNikOrLuhnCard(digits)) return full;
    stats.national_ids_masked += 1;
    return `${digits.slice(0, 4)}-****-****-**${digits.slice(-2)}`;
  });

  // 4. Phone numbers (+62, 628, 08, intl +CC)
  out = out.replace(
    /(?<![A-Za-z0-9/=_])(\+?\d[\d\s.-]{8,16}\d)(?![A-Za-z0-9])/g,
    (full) => {
      const hasPlus = full.trim().startsWith("+");
      const digits = full.replace(/\D/g, "");
      const looksLikePhone =
        (hasPlus && digits.length >= 10 && digits.length <= 15) ||
        (digits.startsWith("08") && digits.length >= 10 && digits.length <= 14) ||
        (digits.startsWith("628") && digits.length >= 11 && digits.length <= 15);
      if (!looksLikePhone) return full;
      stats.phones_masked += 1;
      const prefix = hasPlus ? `+${digits.slice(0, 4)}` : digits.slice(0, 4);
      return `${prefix}-****-**${digits.slice(-2)}`;
    }
  );

  return { redacted: out, stats };
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function anonymizeForLlm(
  redactedText: string,
  fullName?: string,
  email?: string,
  username?: string,
  stats?: RedactionStats
): string {
  let out = redactedText;

  if (email && email.trim()) {
    const re = new RegExp(escapeRegExp(email.trim()), "gi");
    out = out.replace(re, () => {
      if (stats) stats.emails_masked += 1;
      return "[VERIFIED_EMAIL]";
    });
  }

  if (fullName && fullName.trim().length >= 3) {
    const fullRe = new RegExp(escapeRegExp(fullName.trim()), "gi");
    out = out.replace(fullRe, () => {
      if (stats) stats.subject_names_tokenized += 1;
      return "[VERIFIED_SUBJECT]";
    });
    for (const part of fullName.trim().split(/\s+/)) {
      if (part.length >= 3) {
        const partRe = new RegExp(escapeRegExp(part), "gi");
        out = out.replace(partRe, () => {
          if (stats) stats.subject_names_tokenized += 1;
          return "[SUBJECT_TOKEN]";
        });
      }
    }
  }

  if (username && username.trim().length >= 3) {
    const handleRe = new RegExp(escapeRegExp(username.trim()), "gi");
    out = out.replace(handleRe, "[SUBJECT_HANDLE]");
  }

  return out;
}

const SEVERITY_RANK: Record<Severity, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function classifySeverity(
  item: RawFindingInput,
  s1: RedactionStats,
  s2: RedactionStats
): Severity {
  const isUncorroboratedCollision = item.metadata_tags.includes("unverified-handle-collision");
  const isPossibleHomonym = item.metadata_tags.includes("homonym-possible");

  if (
    s1.secrets_masked + s2.secrets_masked > 0 ||
    s1.national_ids_masked + s2.national_ids_masked > 0
  ) {
    return "CRITICAL";
  }

  // Anti-False-Positive: Generic handle collisions without PII never escalate above LOW
  if (isUncorroboratedCollision) {
    return "LOW";
  }

  const lower = `${item.title} ${item.snippet} ${item.metadata_tags.join(" ")}`.toLowerCase();
  if (
    /\b(nik|ktp|passport|password|credential)\b/.test(lower) ||
    lower.includes(".env")
  ) {
    return isPossibleHomonym ? "HIGH" : "CRITICAL";
  }
  if (s1.phones_masked + s2.phones_masked > 0) return "HIGH";

  if (isPossibleHomonym) {
    return ["PDF", "XLSX", "CSV", "DOCX"].includes(item.badge) ? "MEDIUM" : "LOW";
  }

  switch (item.vector) {
    case "dork_document":
      return ["XLSX", "CSV", "PDF"].includes(item.badge) ? "HIGH" : "MEDIUM";
    case "dork_repository":
      return "HIGH";
    case "dork_handle":
      return lower.includes("pastebin") || lower.includes("token") || lower.includes("secret")
        ? "CRITICAL"
        : "HIGH";
    case "email_breach":
      return lower.includes("passwords") || lower.includes("phone") || lower.includes("gov")
        ? "CRITICAL"
        : "HIGH";
    case "password_hash":
      return "CRITICAL";
    case "git_commit_email":
      return "HIGH";
    case "domain_surface":
      return lower.includes("missing dmarc") || lower.includes("no spf") ? "HIGH" : "MEDIUM";
    case "username_footprint":
      return "MEDIUM";
  }
}

export function scoreToGrade(score: number): string {
  if (score <= 12) return "A+";
  if (score <= 25) return "A";
  if (score <= 40) return "B";
  if (score <= 58) return "C";
  if (score <= 75) return "D";
  return "F";
}

function extractDomain(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return url.replace(/^https?:\/\//, "").split("/")[0]?.toLowerCase() || "unknown";
  }
}

export function localIssueOtpChallenge(params: {
  callerDid: string;
  fullName: string;
  email: string;
  otpCode: string;
  ttlSecs?: number;
}) {
  const store = loadLocalStore();
  const callerHex = normalizeDidHex(params.callerDid);
  const nowSecs = Math.floor(Date.now() / 1000);
  const ttl = Math.min(900, Math.max(60, params.ttlSecs ?? 600));

  store.challenges[callerHex] = {
    otp_commitment: computeOtpCommitment(callerHex, params.email, params.otpCode),
    subject_name_hash: sha256Hex(normalizeIdentity(params.fullName)),
    subject_email_hash: sha256Hex(normalizeIdentity(params.email)),
    expires_at_secs: nowSecs + ttl,
  };
  store.seq_no += 1;
  store.total_wasm_executions += 1;
  store.last_updated_secs = nowSecs;
  saveLocalStore(store);

  return {
    expires_at_secs: nowSecs + ttl,
    seq_no: store.seq_no,
  };
}

export function localVerifyOtpChallenge(params: {
  callerDid: string;
  fullName: string;
  email: string;
  otpCode: string;
}) {
  const store = loadLocalStore();
  const callerHex = normalizeDidHex(params.callerDid);
  const nowSecs = Math.floor(Date.now() / 1000);
  const challenge = store.challenges[callerHex];

  if (!challenge) {
    throw new Error("OWNERSHIP_CHALLENGE_MISSING: No active OTP challenge inside enclave");
  }
  if (nowSecs > challenge.expires_at_secs) {
    delete store.challenges[callerHex];
    saveLocalStore(store);
    throw new Error("OWNERSHIP_CHALLENGE_EXPIRED: Enclave OTP challenge expired");
  }

  const expectedNameHash = sha256Hex(normalizeIdentity(params.fullName));
  const expectedEmailHash = sha256Hex(normalizeIdentity(params.email));
  const candidateCommitment = computeOtpCommitment(callerHex, params.email, params.otpCode);

  if (
    challenge.subject_name_hash !== expectedNameHash ||
    challenge.subject_email_hash !== expectedEmailHash ||
    challenge.otp_commitment !== candidateCommitment
  ) {
    throw new Error("OWNERSHIP_VERIFICATION_FAILED: Invalid OTP code or mismatched identity");
  }

  // Immediately destroy raw challenge commitment
  delete store.challenges[callerHex];

  const grantHash = computeOwnershipGrantHash(callerHex, params.fullName, params.email);
  const expiresAt = nowSecs + 86400 * 7;
  store.grants[callerHex] = {
    grant_hash: grantHash,
    subject_name_hash: expectedNameHash,
    subject_email_hash: expectedEmailHash,
    verification_method: "enclave_email_otp",
    verified_at_secs: nowSecs,
    expires_at_secs: expiresAt,
  };
  store.seq_no += 1;
  store.total_wasm_executions += 1;
  store.last_updated_secs = nowSecs;
  saveLocalStore(store);

  return {
    verified: true,
    ownership_grant_hash: grantHash,
    verification_method: "enclave_email_otp",
    expires_at_secs: expiresAt,
    claims_digest_sha256: sha256Hex(grantHash),
    seq_no: store.seq_no,
  };
}

export function localVerifySignedIdentityProof(params: {
  callerDid: string;
  fullName: string;
  email: string;
  provider: string;
  ephemeralProofToken: string;
}) {
  const store = loadLocalStore();
  const callerHex = normalizeDidHex(params.callerDid);
  const nowSecs = Math.floor(Date.now() / 1000);

  if (normalizeIdentity(params.fullName).length < 3 || !params.email.includes("@")) {
    throw new Error("INVALID_INPUT: Full name and valid email are required");
  }
  if (params.ephemeralProofToken.trim().length < 12) {
    throw new Error("OWNERSHIP_VERIFICATION_FAILED: Ephemeral proof token invalid");
  }

  const grantHash = computeOwnershipGrantHash(callerHex, params.fullName, params.email);
  const expiresAt = nowSecs + 86400 * 7;
  store.grants[callerHex] = {
    grant_hash: grantHash,
    subject_name_hash: sha256Hex(normalizeIdentity(params.fullName)),
    subject_email_hash: sha256Hex(normalizeIdentity(params.email)),
    verification_method: `signed_${normalizeIdentity(params.provider)}`,
    verified_at_secs: nowSecs,
    expires_at_secs: expiresAt,
  };
  store.seq_no += 1;
  store.total_wasm_executions += 1;
  store.last_updated_secs = nowSecs;
  saveLocalStore(store);

  return {
    verified: true,
    ownership_grant_hash: grantHash,
    verification_method: store.grants[callerHex].verification_method,
    expires_at_secs: expiresAt,
    claims_digest_sha256: sha256Hex(grantHash),
    seq_no: store.seq_no,
  };
}

export function localEvaluateAndScrub(params: {
  callerDid: string;
  tenantDidHex: string;
  fullName?: string;
  email?: string;
  username?: string;
  domain?: string;
  fullNameDorkingEnabled: boolean;
  ownershipGrantHash?: string;
  passwordPwnedCount?: number | null;
  completedRemediationIds: string[];
  rawFindings: RawFindingInput[];
}): { evaluation: EnclaveEvaluation; seqNo: number; timestampSecs: number } {
  const store = loadLocalStore();
  const callerHex = normalizeDidHex(params.callerDid);
  const nowSecs = Math.floor(Date.now() / 1000);

  const hasNameDorkVectors =
    params.fullNameDorkingEnabled ||
    params.rawFindings.some(
      (f) => f.vector === "dork_document" || f.vector === "dork_repository"
    );

  if (hasNameDorkVectors) {
    const name = (params.fullName || "").trim();
    const email = (params.email || "").trim();
    if (!name || !email) {
      store.anti_doxxing_blocks += 1;
      store.total_wasm_executions += 1;
      saveLocalStore(store);
      throw new Error(
        "ANTI_DOXXING_VIOLATION: Full-name dorking requires verified full_name and email self-ownership"
      );
    }
    const expectedGrant = computeOwnershipGrantHash(callerHex, name, email);
    const providedOk = params.ownershipGrantHash === expectedGrant;
    const stored = store.grants[callerHex];
    const kvOk = Boolean(
      stored && stored.grant_hash === expectedGrant && nowSecs <= stored.expires_at_secs
    );
    if (!providedOk && !kvOk) {
      store.anti_doxxing_blocks += 1;
      store.total_wasm_executions += 1;
      saveLocalStore(store);
      throw new Error(
        "ANTI_DOXXING_VIOLATION: Caller DID lacks verified T3 TEE self-ownership grant for requested full_name"
      );
    }
  }

  const totalRedactions: RedactionStats = {
    national_ids_masked: 0,
    phones_masked: 0,
    emails_masked: 0,
    secrets_masked: 0,
    subject_names_tokenized: 0,
  };

  let dorkScore = 0;
  let breachScore = 0;
  let corrScore = 0;
  let domainScore = 0;

  let hasDocPii = false;
  let hasGitEmail = false;
  let hasBreach = false;
  let hasSocialHandle = false;

  const scrubbedFindings: ScrubbedFinding[] = [];

  for (const item of params.rawFindings) {
    const { redacted: titleRedacted, stats: s1 } = scrubTextInEnclave(item.title);
    const { redacted: snippetRedacted, stats: s2 } = scrubTextInEnclave(item.snippet);

    const localStats: RedactionStats = {
      national_ids_masked: s1.national_ids_masked + s2.national_ids_masked,
      phones_masked: s1.phones_masked + s2.phones_masked,
      emails_masked: s1.emails_masked + s2.emails_masked,
      secrets_masked: s1.secrets_masked + s2.secrets_masked,
      subject_names_tokenized: 0,
    };

    const llmSafeSummary = anonymizeForLlm(
      `${titleRedacted}: ${snippetRedacted}`,
      params.fullName,
      params.email,
      params.username,
      localStats
    );

    const severity = classifySeverity(item, s1, s2);

    switch (item.vector) {
      case "dork_document":
        if (!item.metadata_tags.includes("homonym-possible") || severity === "CRITICAL" || severity === "HIGH") {
          hasDocPii = true;
        }
        dorkScore +=
          severity === "CRITICAL" ? 16 : severity === "HIGH" ? 11 : severity === "MEDIUM" ? 6 : 2;
        break;
      case "dork_repository":
        if (!item.metadata_tags.includes("homonym-possible") || severity === "CRITICAL" || severity === "HIGH") {
          hasDocPii = true;
        }
        dorkScore += severity === "CRITICAL" ? 13 : severity === "HIGH" ? 9 : severity === "MEDIUM" ? 5 : 2;
        break;
      case "dork_handle":
        dorkScore += severity === "CRITICAL" ? 15 : severity === "HIGH" ? 10 : 5;
        break;
      case "email_breach":
        hasBreach = true;
        breachScore += severity === "CRITICAL" ? 14 : severity === "HIGH" ? 9 : 5;
        break;
      case "password_hash":
        hasBreach = true;
        breachScore += 15;
        break;
      case "git_commit_email":
        hasGitEmail = true;
        corrScore += 10;
        break;
      case "username_footprint":
        if (!item.metadata_tags.includes("unverified-handle-collision")) {
          hasSocialHandle = true;
          corrScore += 3;
        } else {
          corrScore += 1;
        }
        break;
      case "domain_surface":
        domainScore +=
          severity === "CRITICAL" || severity === "HIGH" ? 7 : severity === "MEDIUM" ? 4 : 2;
        break;
    }

    totalRedactions.national_ids_masked += localStats.national_ids_masked;
    totalRedactions.phones_masked += localStats.phones_masked;
    totalRedactions.emails_masked += localStats.emails_masked;
    totalRedactions.secrets_masked += localStats.secrets_masked;
    totalRedactions.subject_names_tokenized += localStats.subject_names_tokenized;

    const redactionCount =
      s1.national_ids_masked +
      s1.phones_masked +
      s1.emails_masked +
      s1.secrets_masked +
      s2.national_ids_masked +
      s2.phones_masked +
      s2.emails_masked +
      s2.secrets_masked;

    scrubbedFindings.push({
      id: item.id,
      vector: item.vector,
      badge: item.badge,
      severity,
      title_redacted: titleRedacted,
      snippet_redacted: snippetRedacted,
      llm_safe_summary: llmSafeSummary,
      source_url: item.source_url,
      source_domain: extractDomain(item.source_url),
      source_label: item.source_label,
      published_date: item.published_date ?? null,
      redaction_count: redactionCount,
      metadata_tags: item.metadata_tags,
    });
  }

  if (params.passwordPwnedCount && params.passwordPwnedCount > 0) {
    hasBreach = true;
    breachScore += params.passwordPwnedCount > 1000 ? 16 : 11;
  }

  const doxxingChainDetected =
    (hasSocialHandle && hasGitEmail) || (hasDocPii && (hasBreach || hasGitEmail));
  if (doxxingChainDetected) corrScore += 8;

  scrubbedFindings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

  const vectorScores: VectorScores = {
    dork_exposure: Math.min(35, dorkScore),
    breach_severity: Math.min(30, breachScore),
    identity_correlation: Math.min(20, corrScore),
    domain_surface: Math.min(15, domainScore),
  };

  const rawUnmitigatedScore = Math.min(
    100,
    vectorScores.dork_exposure +
      vectorScores.breach_severity +
      vectorScores.identity_correlation +
      vectorScores.domain_surface
  );

  const completedSet = new Set(params.completedRemediationIds);
  const remediations = buildRemediations(
    scrubbedFindings,
    params.passwordPwnedCount ?? null,
    completedSet
  );

  const mitigationCredit = remediations
    .filter((r) => r.completed)
    .reduce((acc, r) => acc + r.score_reduction, 0);

  const exposureScore = Math.max(0, rawUnmitigatedScore - mitigationCredit);
  const securityGrade = scoreToGrade(exposureScore);

  const { nodes, edges } = buildAttackGraph(
    params,
    scrubbedFindings,
    doxxingChainDetected,
    exposureScore
  );

  const totalPiiCount =
    totalRedactions.national_ids_masked +
    totalRedactions.phones_masked +
    totalRedactions.emails_masked +
    totalRedactions.secrets_masked +
    totalRedactions.subject_names_tokenized;

  const llmLines = [
    "T3_ENCLAVE_SANITIZED_BRIEF (0% RAW PII)",
    `ExposureScore=${exposureScore}/100 Grade=${securityGrade} DoxxingChain=${doxxingChainDetected} TotalPIIRedactedInWASM=${totalPiiCount}`,
    `VectorSubscores: Dork=${vectorScores.dork_exposure}/35 Breach=${vectorScores.breach_severity}/30 Correlation=${vectorScores.identity_correlation}/20 Domain=${vectorScores.domain_surface}/15`,
    ...scrubbedFindings
      .slice(0, 10)
      .map(
        (f, i) =>
          `[#${i + 1} ${f.vector}/${f.badge} Sev=${f.severity} Host=${f.source_domain}] ${f.llm_safe_summary}`
      ),
  ];
  const llmSanitizedBrief = llmLines.join("\n");

  store.seq_no += 1;
  const seqNo = store.seq_no;

  const didCommitment = sha256Hex(`DID_METRIC|${callerHex}`).slice(0, 24);
  if (!store.unique_did_commitments.includes(didCommitment)) {
    store.unique_did_commitments.push(didCommitment);
  }
  store.total_wasm_executions += 1;
  store.total_exposures_detected += scrubbedFindings.length;
  store.total_pii_tokens_scrubbed += totalPiiCount;
  store.last_updated_secs = nowSecs;
  saveLocalStore(store);

  const claimsDigestHex = sha256Hex(
    `${DOMAIN_TAG}|RECEIPT|tenant=${params.tenantDidHex}|caller=${callerHex}|seq=${seqNo}|ts=${nowSecs}|score=${exposureScore}|findings=${scrubbedFindings.length}|redactions=${totalPiiCount}`
  );

  return {
    seqNo,
    timestampSecs: nowSecs,
    evaluation: {
      exposure_score: exposureScore,
      raw_unmitigated_score: rawUnmitigatedScore,
      security_grade: securityGrade,
      vector_scores: vectorScores,
      redaction_stats: totalRedactions,
      doxxing_chain_detected: doxxingChainDetected,
      findings: scrubbedFindings,
      graph_nodes: nodes,
      graph_edges: edges,
      remediations,
      llm_sanitized_brief: llmSanitizedBrief,
      claims_digest_hex: claimsDigestHex,
    },
  };
}

function buildRemediations(
  findings: ScrubbedFinding[],
  passwordPwnedCount: number | null,
  completedSet: Set<string>
): RemediationItem[] {
  const items: RemediationItem[] = [];

  for (const f of findings.slice(0, 6)) {
    if (f.vector === "dork_document" || f.vector === "dork_repository") {
      const id = `rem-takedown-${f.id}`;
      items.push({
        id,
        priority: f.severity,
        title: `Submit UU PDP / GDPR Erasure & Google De-indexing for ${f.badge} on ${f.source_domain}`,
        category: "document_takedown",
        score_reduction: 10,
        target_url: f.source_url,
        completed: completedSet.has(id),
      });
    } else if (f.vector === "git_commit_email" && !items.some((x) => x.id === "rem-git-noreply")) {
      items.push({
        id: "rem-git-noreply",
        priority: "HIGH",
        title:
          "Enable GitHub Private Commit Email (`users.noreply.github.com`) & block command-line email pushes",
        category: "git_hygiene",
        score_reduction: 9,
        target_url: "https://github.com/settings/emails",
        completed: completedSet.has("rem-git-noreply"),
      });
    } else if (f.vector === "email_breach" && !items.some((x) => x.id === "rem-breach-rotation")) {
      items.push({
        id: "rem-breach-rotation",
        priority: "CRITICAL",
        title:
          "Rotate credentials & enforce hardware/passkey 2FA across breached email accounts",
        category: "credential_defense",
        score_reduction: 12,
        target_url: null,
        completed: completedSet.has("rem-breach-rotation"),
      });
    } else if (
      f.vector === "domain_surface" &&
      (f.title_redacted.toLowerCase().includes("dmarc") ||
        f.title_redacted.toLowerCase().includes("spf")) &&
      !items.some((x) => x.id === "rem-dns-dmarc")
    ) {
      items.push({
        id: "rem-dns-dmarc",
        priority: "HIGH",
        title: "Publish strict `_dmarc` (`p=quarantine`/`p=reject`) & `-all` SPF TXT records",
        category: "domain_hardening",
        score_reduction: 6,
        target_url: null,
        completed: completedSet.has("rem-dns-dmarc"),
      });
    } else if (f.vector === "dork_handle") {
      const id = `rem-handle-${f.id}`;
      items.push({
        id,
        priority: f.severity,
        title: `Revoke & purge exposed config/paste artifact on ${f.source_domain}`,
        category: "secret_revocation",
        score_reduction: 11,
        target_url: f.source_url,
        completed: completedSet.has(id),
      });
    }
  }

  if (passwordPwnedCount && passwordPwnedCount > 0) {
    items.unshift({
      id: "rem-hibp-password",
      priority: "CRITICAL",
      title: `Immediately replace compromised password hash (observed ${passwordPwnedCount.toLocaleString()}x in global breach corpus)`,
      category: "credential_defense",
      score_reduction: 15,
      target_url: null,
      completed: completedSet.has("rem-hibp-password"),
    });
  }

  if (items.length === 0) {
    items.push({
      id: "rem-continuous-watchdog",
      priority: "LOW",
      title:
        "Activate T3 TEE Encrypted Watchdog (`tenant.maps`) for zero-knowledge continuous dork monitoring",
      category: "proactive_monitoring",
      score_reduction: 3,
      target_url: null,
      completed: completedSet.has("rem-continuous-watchdog"),
    });
  }

  return items;
}

function buildAttackGraph(
  params: { username?: string; email?: string },
  findings: ScrubbedFinding[],
  doxxingChain: boolean,
  exposureScore: number
): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];

  nodes.push({
    id: "subject-core",
    label: "Verified Self-Identity (TEE Protected)",
    llm_label: "[VERIFIED_SUBJECT_DID]",
    kind: "identity_root",
    risk_level: exposureScore >= 60 ? "CRITICAL" : exposureScore >= 35 ? "HIGH" : "LOW",
  });

  if (params.username?.trim()) {
    nodes.push({
      id: "vec-handle",
      label: `Public Handle (@${params.username.trim()})`,
      llm_label: "[SUBJECT_HANDLE]",
      kind: "handle",
      risk_level: "MEDIUM",
    });
    edges.push({
      id: "e-root-handle",
      source: "subject-core",
      target: "vec-handle",
      relation: "operates_handle",
      risk_weight: 2,
    });
  }

  if (params.email?.trim()) {
    const { redacted } = scrubTextInEnclave(params.email.trim());
    nodes.push({
      id: "vec-email",
      label: `Email Selector (${redacted})`,
      llm_label: "[VERIFIED_EMAIL]",
      kind: "email",
      risk_level: "MEDIUM",
    });
    edges.push({
      id: "e-root-email",
      source: "subject-core",
      target: "vec-email",
      relation: "owns_selector",
      risk_weight: 2,
    });
  }

  const hasHandleNode = nodes.some((n) => n.id === "vec-handle");
  const hasEmailNode = nodes.some((n) => n.id === "vec-email");

  findings.slice(0, 7).forEach((f, idx) => {
    const nodeId = `finding-${idx}`;
    const shortLabel = `${f.badge}: ${f.source_domain}`;
    nodes.push({
      id: nodeId,
      label: shortLabel,
      llm_label: shortLabel,
      kind: f.vector,
      risk_level: f.severity,
    });

    let parent = "subject-core";
    if (
      (f.vector === "username_footprint" ||
        f.vector === "dork_handle" ||
        f.vector === "git_commit_email") &&
      hasHandleNode
    ) {
      parent = "vec-handle";
    } else if (
      (f.vector === "email_breach" || f.vector === "password_hash") &&
      hasEmailNode
    ) {
      parent = "vec-email";
    }

    edges.push({
      id: `e-${parent}-${nodeId}`,
      source: parent,
      target: nodeId,
      relation:
        f.vector === "git_commit_email"
          ? "leaks_commit_email"
          : f.vector === "email_breach"
            ? "exposed_in_breach"
            : f.vector === "dork_document" || f.vector === "dork_repository"
              ? "indexed_public_document"
              : f.vector === "domain_surface"
                ? "exposes_infrastructure"
                : "correlates_footprint",
      risk_weight:
        f.severity === "CRITICAL" ? 5 : f.severity === "HIGH" ? 4 : f.severity === "MEDIUM" ? 2 : 1,
    });

    if (f.vector === "git_commit_email" && hasEmailNode) {
      edges.push({
        id: `e-${nodeId}-email-bridge`,
        source: nodeId,
        target: "vec-email",
        relation: "deanonymizes_to_email",
        risk_weight: 5,
      });
    }
  });

  if (doxxingChain || exposureScore >= 45) {
    nodes.push({
      id: "threat-outcome",
      label: doxxingChain
        ? "Doxxing Chain -> Spear-Phishing & Account Takeover"
        : "Credential Stuffing / Identity Impersonation Risk",
      llm_label: "THREAT_SYNTHESIS_ATO_DOXXING",
      kind: "threat_outcome",
      risk_level: "CRITICAL",
    });

    nodes
      .filter(
        (n) =>
          n.id.startsWith("finding-") &&
          (n.risk_level === "CRITICAL" || n.risk_level === "HIGH")
      )
      .slice(0, 3)
      .forEach((n) => {
        edges.push({
          id: `e-${n.id}-threat`,
          source: n.id,
          target: "threat-outcome",
          relation: "enables_attack_path",
          risk_weight: 5,
        });
      });
  }

  return { nodes, edges };
}

export function localManageWatchdog(
  callerDid: string,
  tenantDidHex: string,
  action:
    | {
        type: "upsert";
        enabled: boolean;
        interval_hours: number;
        alert_threshold: number;
        telegram_chat_id?: string;
        selectors_commitment_hash: string;
        completed_remediation_ids: string[];
        last_exposure_score: number;
      }
    | { type: "get" }
    | { type: "delete" }
) {
  const store = loadLocalStore();
  const callerHex = normalizeDidHex(callerDid);
  const nowSecs = Math.floor(Date.now() / 1000);
  const mapNamespace = `z:${tenantDidHex}:zerotrace_watchdog`;

  if (action.type === "upsert") {
    const cfg: WatchdogConfigState = {
      enabled: action.enabled,
      interval_hours: Math.min(168, Math.max(1, action.interval_hours)),
      alert_threshold: Math.min(100, Math.max(0, action.alert_threshold)),
      telegram_configured: Boolean(action.telegram_chat_id?.trim()),
      telegram_chat_id: action.telegram_chat_id?.trim() || undefined,
      selectors_commitment_hash: action.selectors_commitment_hash,
      completed_remediation_ids: action.completed_remediation_ids,
      last_exposure_score: action.last_exposure_score,
      updated_at_secs: nowSecs,
      map_namespace: mapNamespace,
    };
    store.watchdogs[callerHex] = cfg;
    store.seq_no += 1;
    store.total_wasm_executions += 1;
    store.last_updated_secs = nowSecs;
    saveLocalStore(store);
    return { saved: true, watchdog: cfg, seq_no: store.seq_no };
  }

  if (action.type === "get") {
    return {
      found: Boolean(store.watchdogs[callerHex]),
      watchdog: store.watchdogs[callerHex] ?? null,
      map_namespace: mapNamespace,
    };
  }

  const existed = Boolean(store.watchdogs[callerHex]);
  delete store.watchdogs[callerHex];
  store.seq_no += 1;
  store.total_wasm_executions += 1;
  saveLocalStore(store);
  return { deleted: existed };
}

export function incrementSocialShareMetric(): void {
  const store = loadLocalStore();
  store.social_shares_generated += 1;
  store.last_updated_secs = Math.floor(Date.now() / 1000);
  saveLocalStore(store);
}
