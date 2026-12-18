<p align="center">
  <img src="./public/brand/zerotrace-banner.jpg" alt="ZeroTrace — Confidential Self-OSINT & Anti-Doxxing Agent on Terminal 3 TEE" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Terminal%203%20TEE-Contract%20%231265-c5ff4a?style=for-the-badge&labelColor=000000" alt="Terminal 3 TEE Contract #1265" />
  <img src="https://img.shields.io/badge/Enclave-wasm32--wasip2-ffffff?style=for-the-badge&labelColor=000000" alt="wasm32-wasip2" />
  <img src="https://img.shields.io/badge/Raw%20PII%20to%20AI-0%25%20Egress-c5ff4a?style=for-the-badge&labelColor=000000" alt="0% PII Egress" />
  <img src="https://img.shields.io/badge/Data%20Sources-100%25%20Live%20Public%20APIs-ffffff?style=for-the-badge&labelColor=000000" alt="100% Live APIs" />
</p>

# ZeroTrace: Confidential Self-OSINT & Anti-Doxxing Defense Agent

**Autonomous Personal Data-Exposure Defense on Terminal 3 Network TEE (`wasm32-wasip2`)**

Built for the **Terminal 3 Build+Scale Agent Micro Grant** on DoraHacks.

ZeroTrace lets individuals safely audit their own exposed public footprint (leaked campus/government PDFs & spreadsheets containing National IDs and phone numbers, email data breaches, GitHub commit email leaks, and domain risks) **without exposing raw PII to the web operator or external LLMs**, while cryptographically blocking third-party doxxing inside a **Terminal 3 Trusted Execution Environment (TEE)**.

---

## Live Terminal 3 Testnet Proof

| Artifact | Verified Testnet Value |
| :--- | :--- |
| **Network** | Terminal 3 Testnet (`https://cn-api.sg.testnet.t3n.terminal3.io`) |
| **SDK** | `@terminal3/t3n-sdk` (ML-KEM-768 + AES-256-GCM enclave handshake) |
| **Deployed WASM Contract** | `z:f0d5dafb8f200253a7b7525a05abaca62757bb43:zerotrace-enclave@0.1.2` |
| **Contract ID** | `#1265` (`zerotrace_enclave.wasm`, 374.3 KB, `wasm32-wasip2`, `tenant-base`) |
| **Private `tenant.maps` (ACL: `[1265]`)** | `zerotrace_grants`, `zerotrace_challenges`, `zerotrace_watchdog`, `zerotrace_metrics` |
| **Verified CCF Merkle Execution** | Ledger `seq_no #438937` (`kv_store::set_claims_digest`) |

---

## Why Terminal 3 TEE Is Cryptographically Mandatory

Conventional web OSINT scanners create two severe privacy risks: anyone can abuse them to dox strangers, and submitting your Name + Email + Handle + Domain hands your full identity graph to the website database and third-party AI APIs.

ZeroTrace solves both inside hardware-enforced T3N enclaves:

1. **Anti-Doxxing / Verified Self-Ownership Lock (`verify-ownership`)**
   - Deep Full-Name Google Dorking (`filetype:pdf`, `filetype:xlsx`, `docx`, `csv`, `scribd`, `studocu`) is locked behind a one-time email verification code committed as a **salted SHA-256 hash** inside `z:<tid>:zerotrace_challenges`.
   - Upon verification in Rust WASM memory, the raw challenge is **immediately destroyed** via `kv_store::delete`, leaving only a non-reversible `ownership_grant_hash` in `z:<tid>:zerotrace_grants`.
   - Any unverified attempt to scan a third party's full name is rejected with HTTP `403 ANTI_DOXXING_VIOLATION`.

2. **Zero-Exposure Identity Graph & Hardware PII Scrubbing (`scrub-and-score`)**
   - All raw OSINT findings pass into `zerotrace_enclave.wasm` (compiled in `tenant-base` world with **zero outbound HTTP egress**).
   - Inside enclave RAM, Dukcapil-validated 16-digit Indonesian NIKs (`3273-****-****-**08`), phone numbers (`+6281-****-**66`), emails (`ri***@domain.ac.id`), API secrets (`ghp_****...**9z`), and subject names (`[VERIFIED_SUBJECT]`) are redacted before leaving the enclave.
   - A 32-byte SHA-256 attestation digest is anchored to the T3N CCF Merkle ledger via `kv_store::set_claims_digest`.
   - The downstream AI Security Analyst **only ever receives 0%-PII tokenized graph nodes**.

---

## Architecture

```mermaid
flowchart LR
    U["User Browser (EN / ID)<br/>did:t3n + WebCrypto SHA-1"] -->|Quick Audit or OTP Verified| API["Next.js App Router API"]
    API -->|Legal Public APIs Only| OSINT["4-Vector OSINT Engine<br/>Serper/Brave · XposedOrNot · HIBP<br/>GitHub/7 Platforms · crt.sh/DoH"]
    OSINT -->|Raw Snippets| TEE["Terminal 3 TEE Enclave<br/>zerotrace-enclave@0.1.2 (#1265)<br/>wasm32-wasip2 · 0% HTTP Egress"]
    TEE -->|kv_store::delete OTP<br/>Encrypted tenant.maps| KV["Private T3N Maps<br/>grants · challenges · watchdog · metrics"]
    TEE -->|0%-PII Tokenized Graph| AI["AI Security Analyst<br/>Gemini / OpenAI-Compatible"]
    TEE -->|Redacted Findings +<br/>32B Merkle Receipt| UI["ZeroTrace Console<br/>Score · Attack Graph · Takedown Kit<br/>0%-PII OG Card · /metrics"]
```

---

## 4 Real OSINT Vectors (100% Live APIs, 0% Mock, Anti-False-Positive)

| Vector | Legal Public Data Source | Anti-False-Positive Hardening |
| :--- | :--- | :--- |
| **01. Defensive Dorking** | Serper.dev / Brave Search (`PDF`, `XLSX`, `DOCX`, `CSV`, CV repos, pastes) | Exact-phrase match + homonym corroboration + T3 TEE OTP lock |
| **02. Breach & Password** | XposedOrNot Breach API + HIBP Pwned Passwords Range API | HTTP-200 sentinel check + browser-only WebCrypto SHA-1 (only 5-char prefix sent, `Add-Padding` enabled) |
| **03. Handle & Git Commits** | GitHub, GitLab, HackerNews, Reddit, npm, Keybase, Gravatar | Strict `author.login` verification on Git commits (ignores merged PR commits from others) + exact npm maintainer match |
| **04. Domain Surface** | `crt.sh` Certificate Transparency + Cloudflare DoH TXT (`SPF`/`DMARC`) | Strict FQDN suffix filtering + wildcard cert deduplication |

---

## 5 Concrete Outputs for Users & Judges

1. **Digital Exposure Score (0 to 100) & T3 Enclave Receipt:** Per-vector breakdown with live `did:t3n`, CCF `seq_no`, and 32-byte Merkle SHA-256 proof.
2. **Redacted Findings Feed:** Source URLs, file-type badges (`PDF`, `XLSX`, `COMMIT`, `BREACH`), severity ratings, and WASM-masked snippets.
3. **Interactive Identity & Attack-Path Graph + 0%-PII AI Analyst:** Clickable node-and-edge graph exposing multi-hop doxxing chains (e.g., `Handle -> Commit Email -> Breach + Public PDF -> Account Takeover`) with inspectable 0%-PII LLM prompt proof.
4. **1-Click Active Takedown & Remediation Kit:** Auto-filled **GDPR Art. 17** and **Indonesian PDP Law (UU No. 27/2022)** erasure notices, direct Google Search removal links, and a live score-reducing checklist.
5. **Continuous Encrypted Watchdog, Viral 0%-PII Share Card & `/metrics`:** Encrypted `z:<tid>:zerotrace_watchdog` persistence with optional Telegram alerts, dynamic `1200x630` PNG cards (`/api/og`, `/share`) mentioning `@terminal3io`, and a public judge telemetry dashboard at `/metrics`.

---

## Repository Structure

```text
.
├── contracts/zerotrace-enclave/        # Rust WASI Preview 2 TEE contract (wasm32-wasip2)
│   ├── wit/world.wit                   # Exports z:zerotrace-enclave@0.1.0 (tenant-base)
│   ├── wit/deps/                       # Official T3N host:interfaces@2.4.0 & host:tenant@2.0.0
│   ├── src/logic.rs                    # Dukcapil NIK validator, PII scrubber, anti-doxxing & scoring
│   ├── src/lib.rs                      # WIT guest bindings, tenant.maps KV & Merkle claims digest
│   ├── tests/enclave_logic.rs          # Rust unit tests (npm run t3:test-wasm)
│   └── artifacts/zerotrace_enclave.wasm
├── scripts/deploy-t3-contract.ts       # Registers WASM & binds 4 private tenant.maps on T3N
├── src/lib/t3/
│   ├── t3n-service.ts                  # Live @terminal3/t3n-sdk handshake & executeAndDecode
│   └── enclave-engine.ts               # Local encrypted fallback when T3N_API_KEY is unset
├── src/lib/osint/                      # Real public OSINT clients (dorking, breach, footprint, domain)
├── src/lib/ai/analyst.ts               # 0%-PII AI Security Analyst (OpenAI-compat / Gemini)
├── src/components/                     # AttackGraph, FindingCard, RemediationKit, WatchdogAndShare, ZeroTraceLogo
└── src/app/
    ├── page.tsx                        # Interactive Blueprint Landing Page + Live Redactor & Graph Showcase
    ├── console/page.tsx                # Dual-Mode Self-OSINT Console (Quick Audit + OTP Deep Dorking)
    ├── metrics/page.tsx                # Public 0%-PII Traction & T3 Credit Telemetry for Judges
    ├── share/page.tsx                  # Viral 0%-PII Defense Grade Share Page
    └── api/                            # session, ownership, osint/scan, watchdog, metrics, og
```

---

## Local Setup & Quickstart

### 1. Install Dependencies & Configure Environment

```bash
npm install
cp .env.example .env.local
```

Configure `.env.local` (never commit `.env.local`):

| Variable | Required | Purpose |
| :--- | :--- | :--- |
| `T3N_API_KEY` | Yes (Live TEE) | Terminal 3 API key from [terminal3.io/claim-page](https://www.terminal3.io/claim-page) |
| `T3N_ENVIRONMENT` | Yes | `testnet` |
| `T3N_CONTRACT_VERSION` | Yes | `0.1.2` |
| `SERPER_API_KEY` | Recommended | Live Google Defensive Dorking via [serper.dev](https://serper.dev) (or `BRAVE_SEARCH_API_KEY`) |
| `GMAIL_USER` + `GMAIL_APP_PASSWORD` | Recommended | Free zero-DNS SMTP delivery for TEE OTP codes (or `RESEND_API_KEY` + `OTP_FROM_EMAIL`) |
| `GEMINI_API_KEY` or `LLM_API_KEY` | Optional | Live AI Security Analyst over 0%-PII tokens (falls back cleanly if unset) |
| `TELEGRAM_BOT_TOKEN` | Optional | 0%-PII Continuous Encrypted Watchdog alerts |
| `NEXT_PUBLIC_APP_URL` | Production | Public app origin for `/api/og` social card previews |

### 2. Test & Build the Rust `wasm32-wasip2` Enclave Contract

```bash
npm run t3:test-wasm
npm run t3:build-wasm
```

### 3. Deploy Contract & Provision Private `tenant.maps` on T3N

```bash
npm run t3:deploy
```

### 4. Run Locally

```bash
npm run dev
```

Open `http://localhost:3000` (Landing), `http://localhost:3000/console` (Scanner), and `http://localhost:3000/metrics` (Judge Telemetry).

---

## Security Roadmap: Closing Throwaway-Email Threat Models

ZeroTrace currently enforces four layered Anti-Doxxing controls on Deep Full-Name Dorking:
1. **Disposable / Temp-Mail Blocker** (`403 ANTI_DOXXING_DISPOSABLE_EMAIL`)
2. **Name-to-Email Affinity Gate** (`403 ANTI_DOXXING_NAME_MISMATCH`)
3. **1 Verified Subject Lock per `did:t3n`** (`403 ANTI_DOXXING_SUBJECT_LOCKED`)
4. **Hashed-IP Hourly OTP Rate Limit** (`429 ANTI_DOXXING_RATE_LIMITED`) + **WASM Enclave PII Masking** (raw NIK/phone/secrets are never returned unmasked).

**Next Production Milestone: Upgrade to Terminal 3 Verifiable Identity & zkTLS Proof**
Because free email providers do not verify government identity at signup, an adversary could still create a brand-new Gmail containing another person's name. In our next production phase, ZeroTrace will integrate **Terminal 3 Decentralized Verifiable Credentials & zkTLS Identity Proofs** directly inside `zerotrace-enclave.wasm` so the subject's legal name is derived cryptographically from a verified credential (never manually typed by the user) while preserving 0%-PII zero-exposure guarantees.


