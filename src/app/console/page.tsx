"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wallet,
} from "lucide-react";
import { sha1HexUpper, useT3Session } from "@/lib/client/use-t3-session";
import { scoreToGrade } from "@/lib/client/grade";
import { LangSwitcher, useLang } from "@/lib/client/i18n";
import { ZeroTraceLogo } from "@/components/ZeroTraceLogo";
import { AttackGraph } from "@/components/AttackGraph";
import { FindingCard } from "@/components/FindingCard";
import { RemediationKit } from "@/components/RemediationKit";
import { WatchdogAndShare } from "@/components/WatchdogAndShare";
import type { ScanAuditResponse } from "@/types/zerotrace";

type FilterTab = "ALL" | "HIGH_RISK" | "DORK" | "BREACH" | "FOOTPRINT" | "DOMAIN";

declare global {
  interface Window {
    ethereum?: {
      request: (args: { method: string; params?: unknown[] }) => Promise<unknown>;
    };
  }
}

export default function ZeroTraceConsolePage() {
  const { t } = useLang();
  const { session, loading: sessionLoading, rotate } = useT3Session();
  const [customWalletDid, setCustomWalletDid] = useState<string | null>(null);

  const activeDid = customWalletDid || session?.userDid || "";

  // OSINT Selector State
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [domain, setDomain] = useState("");
  const [passwordCandidate, setPasswordCandidate] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [kanonPrefixPreview, setKanonPrefixPreview] = useState<string | null>(null);

  // Full-Name Defensive Dorking & T3 TEE Anti-Doxxing Ownership State
  const [fullNameEnabled, setFullNameEnabled] = useState(false);
  const [fullName, setFullName] = useState("");
  const [otpRequested, setOtpRequested] = useState(false);
  const [otpInput, setOtpInput] = useState("");
  const [sandboxOtpHint, setSandboxOtpHint] = useState<string | null>(null);
  const [ownershipGrantHash, setOwnershipGrantHash] = useState<string | null>(null);
  const [verifiedIdentityKey, setVerifiedIdentityKey] = useState<string | null>(null);
  const [ownershipBusy, setOwnershipBusy] = useState(false);
  const [ownershipMsg, setOwnershipMsg] = useState<string | null>(null);

  // Scan Execution & Output State
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [audit, setAudit] = useState<ScanAuditResponse | null>(null);
  const [completedRemediations, setCompletedRemediations] = useState<Set<string>>(new Set());
  const [filterTab, setFilterTab] = useState<FilterTab>("ALL");
  const [showLlmProof, setShowLlmProof] = useState(false);
  const [copiedDid, setCopiedDid] = useState(false);
  const [walletNotice, setWalletNotice] = useState<string | null>(null);
  const [showOptionalFields, setShowOptionalFields] = useState(false);

  const currentIdentityKey = `${activeDid}|${fullName.trim().toLowerCase()}|${email.trim().toLowerCase()}`;
  const isOwnershipValid = Boolean(
    ownershipGrantHash && verifiedIdentityKey === currentIdentityKey
  );

  const handlePasswordChange = async (val: string) => {
    setPasswordCandidate(val);
    if (!val) {
      setKanonPrefixPreview(null);
      return;
    }
    const sha1 = await sha1HexUpper(val);
    setKanonPrefixPreview(sha1.slice(0, 5));
  };

  const handleConnectMetaMask = async () => {
    setWalletNotice(null);
    if (typeof window === "undefined" || !window.ethereum) {
      setWalletNotice(
        t(
          "Info: MetaMask extension is optional. ZeroTrace has already generated and activated a unique T3 Enclave DID in your browser (see the green Active DID badge top-right).",
          "Info: Ekstensi MetaMask tidak diperlukan. ZeroTrace sudah otomatis membuat & mengaktifkan T3 Enclave DID unik di browser Anda (lihat chip DID hijau di pojok kanan atas)."
        )
      );
      return;
    }
    try {
      const accounts = (await window.ethereum.request({
        method: "eth_requestAccounts",
      })) as string[];
      const addr = accounts?.[0];
      if (!addr) return;
      const res = await fetch("/api/t3/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ walletAddress: addr }),
      });
      const json = await res.json();
      if (res.ok && json.userDid) {
        setCustomWalletDid(json.userDid);
        setOwnershipGrantHash(null);
        setWalletNotice(
          t(
            `Bound session to Ethereum Wallet DID: ${json.userDid}`,
            `Terhubung ke Wallet DID: ${json.userDid}`
          )
        );
      }
    } catch (e) {
      setWalletNotice(`${t("Wallet request cancelled", "Wallet dibatalkan")}: ${(e as Error).message}`);
    }
  };

  const handleRequestOtp = async () => {
    if (!activeDid) return;
    if (fullName.trim().length < 3 || !email.includes("@")) {
      setOwnershipMsg(
        t(
          "Enter your Full Name (min 3 chars) and active Email Address first.",
          "Isi Nama Lengkap (min 3 karakter) dan Email aktif terlebih dahulu."
        )
      );
      return;
    }
    setOwnershipBusy(true);
    setOwnershipMsg(null);
    setSandboxOtpHint(null);
    try {
      const res = await fetch("/api/t3/ownership", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "request_otp",
          callerDid: activeDid,
          fullName: fullName.trim(),
          email: email.trim(),
        }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || "OTP challenge failed");
      setOtpRequested(true);
      if (json.sandbox_otp_preview) {
        setSandboxOtpHint(String(json.sandbox_otp_preview));
        setOtpInput(String(json.sandbox_otp_preview));
      }
      setOwnershipMsg(
        json.delivery_mode === "gmail_live_email" || json.delivery_mode === "resend_live_email"
          ? t(
              `OTP dispatched to ${json.masked_target} and salted SHA-256 commitment stored in enclave.`,
              `Kode OTP dikirim ke ${json.masked_target} dan komitmen SHA-256 disimpan di enclave.`
            )
          : t(
              `OTP SHA-256 commitment created inside enclave for ${json.masked_target} (local dev sandbox mode).`,
              `Komitmen OTP dibuat di enclave untuk ${json.masked_target} (mode sandbox lokal).`
            )
      );
    } catch (e) {
      setOwnershipMsg((e as Error).message);
    } finally {
      setOwnershipBusy(false);
    }
  };

  const handleVerifyOtp = async () => {
    if (!activeDid || !otpInput.trim()) return;
    setOwnershipBusy(true);
    setOwnershipMsg(null);
    try {
      const res = await fetch("/api/t3/ownership", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "verify_otp",
          callerDid: activeDid,
          fullName: fullName.trim(),
          email: email.trim(),
          otpCode: otpInput.trim(),
        }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || "Enclave rejected OTP verification");
      setOwnershipGrantHash(json.ownership_grant_hash);
      setVerifiedIdentityKey(currentIdentityKey);
      setOtpRequested(false);
      setOtpInput("");
      setSandboxOtpHint(null);
      setOwnershipMsg(
        t(
          "Self-ownership verified inside T3 TEE. Raw OTP challenge permanently purged from enclave KV.",
          "Kepemilikan terverifikasi di T3 TEE. Kode OTP mentah telah dihancurkan dari KV enclave."
        )
      );
    } catch (e) {
      setOwnershipMsg((e as Error).message);
    } finally {
      setOwnershipBusy(false);
    }
  };

  const executeScan = async (bypassGrantTest = false) => {
    if (!activeDid) return;
    setScanning(true);
    setScanError(null);
    try {
      let sha1Prefix: string | undefined;
      let sha1Suffix: string | undefined;
      if (passwordCandidate) {
        const fullSha1 = await sha1HexUpper(passwordCandidate);
        sha1Prefix = fullSha1.slice(0, 5);
        sha1Suffix = fullSha1.slice(5);
      }

      const res = await fetch("/api/osint/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          callerDid: activeDid,
          fullName: fullName.trim() || undefined,
          email: email.trim() || undefined,
          username: username.trim() || undefined,
          domain: domain.trim() || undefined,
          fullNameDorkingEnabled: bypassGrantTest ? true : fullNameEnabled,
          ownershipGrantHash: bypassGrantTest
            ? "forged_third_party_attempt"
            : isOwnershipValid
              ? ownershipGrantHash
              : undefined,
          passwordSha1Prefix: sha1Prefix,
          passwordSha1Suffix: sha1Suffix,
          completedRemediationIds: Array.from(completedRemediations),
        }),
      });

      const json = await res.json();
      if (!res.ok) {
        throw new Error(json.error || `HTTP ${res.status}`);
      }

      setAudit(json as ScanAuditResponse);
      setFilterTab("ALL");
    } catch (e) {
      setScanError((e as Error).message);
    } finally {
      setScanning(false);
    }
  };

  const toggleRemediation = (id: string) => {
    setCompletedRemediations((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  // Live recalculated score reflecting completed checklist items immediately
  const liveScore = useMemo(() => {
    if (!audit) return 0;
    const credit = audit.evaluation.remediations
      .filter((r) => completedRemediations.has(r.id))
      .reduce((acc, r) => acc + r.score_reduction, 0);
    return Math.max(0, audit.evaluation.raw_unmitigated_score - credit);
  }, [audit, completedRemediations]);

  const liveGrade = useMemo(() => scoreToGrade(liveScore), [liveScore]);

  const filteredFindings = useMemo(() => {
    if (!audit) return [];
    return audit.evaluation.findings.filter((f) => {
      if (filterTab === "HIGH_RISK") return f.severity === "CRITICAL" || f.severity === "HIGH";
      if (filterTab === "DORK")
        return (
          f.vector === "dork_document" ||
          f.vector === "dork_repository" ||
          f.vector === "dork_handle"
        );
      if (filterTab === "BREACH")
        return f.vector === "email_breach" || f.vector === "password_hash";
      if (filterTab === "FOOTPRINT")
        return f.vector === "username_footprint" || f.vector === "git_commit_email";
      if (filterTab === "DOMAIN") return f.vector === "domain_surface";
      return true;
    });
  }, [audit, filterTab]);

  const totalScrubbedCount = audit
    ? audit.evaluation.redaction_stats.national_ids_masked +
      audit.evaluation.redaction_stats.phones_masked +
      audit.evaluation.redaction_stats.emails_masked +
      audit.evaluation.redaction_stats.secrets_masked +
      audit.evaluation.redaction_stats.subject_names_tokenized
    : 0;

  return (
    <div className="min-h-screen w-full overflow-x-hidden flex flex-col">
      {/* Top Forensic Navigation & T3 DID Status Bar */}
      <header className="border-b border-line bg-panel/90 backdrop-blur sticky top-0 z-30 w-full">
        <div className="max-w-7xl mx-auto px-3.5 sm:px-6 py-2.5 sm:py-3 flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex items-center gap-2.5 min-w-0">
            <Link href="/" title="Back to ZeroTrace Homepage" className="shrink-0">
              <ZeroTraceLogo size={32} />
            </Link>
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <Link href="/" className="mono text-sm font-bold tracking-wider text-text hover:text-ok">
                  ZERO<span className="text-ok">TRACE</span>
                </Link>
                <span className="hidden sm:inline-block mono text-[10px] px-1.5 py-0.5 border border-ok/40 bg-ok/10 text-ok">
                  SELF-OSINT SCANNER // T3N TEE
                </span>
              </div>
              <p className="mono text-[11px] text-dim hidden md:block">
                Confidential Self-OSINT · Anti-Doxxing Defensive Dorking · Zero-PII AI Defense
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 max-w-full">
            {/* Active T3 DID Pill */}
            <div className="flex items-center gap-1.5 px-2 sm:px-2.5 py-1.5 rounded border border-ok/40 bg-bg mono text-[10.5px] sm:text-[11px] max-w-full">
              <span className="h-2 w-2 rounded-full bg-ok shrink-0" />
              <Fingerprint size={13} className="text-ok shrink-0 hidden sm:inline" />
              <span className="text-ok font-semibold shrink-0">DID:</span>
              <span className="text-text truncate">
                {sessionLoading
                  ? "handshaking..."
                  : activeDid
                    ? `${activeDid.slice(0, 12)}…${activeDid.slice(-5)}`
                    : "offline"}
              </span>
              {activeDid && (
                <button
                  type="button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(activeDid);
                    setCopiedDid(true);
                    setTimeout(() => setCopiedDid(false), 1400);
                  }}
                  className="text-muted hover:text-text ml-0.5 cursor-pointer shrink-0"
                  title={t("Copy full T3 DID", "Salin penuh T3 DID")}
                  aria-label={t("Copy full T3 DID", "Salin penuh T3 DID")}
                >
                  {copiedDid ? <Check size={12} className="text-ok" /> : <Copy size={12} />}
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setCustomWalletDid(null);
                  setOwnershipGrantHash(null);
                  void rotate();
                }}
                className="text-muted hover:text-text ml-0.5 cursor-pointer shrink-0"
                title={t("Rotate fresh local DID key", "Rotasi kunci DID lokal baru")}
                aria-label={t("Rotate fresh local DID key", "Rotasi kunci DID lokal baru")}
              >
                <RefreshCw size={11} />
              </button>
            </div>

            <button
              type="button"
              onClick={handleConnectMetaMask}
              className="hidden sm:inline-flex btn !py-1.5 !px-2.5 !text-[11px]"
              title={t(
                "Optional: Bind external Ethereum Wallet (SIWE) as T3 DID",
                "Opsional: Gunakan Ethereum Wallet (SIWE) sebagai T3 DID"
              )}
            >
              <Wallet size={12} /> Wallet DID
            </button>

            <Link href="/metrics" className="btn !py-1.5 !px-2.5 !text-[11px]">
              <BarChart3 size={12} className="text-info" /> /metrics
            </Link>

            <LangSwitcher />
          </div>
        </div>
        {scanning && <div className="scanbar" />}
      </header>

      <main className="flex-1 max-w-7xl w-full min-w-0 mx-auto px-3.5 sm:px-6 py-4 sm:py-6 space-y-5 sm:space-y-6">
        {/* Multi-Vector OSINT Console Input Form (FIRST — zero scrolling needed on mobile) */}
        <section className="panel p-4 sm:p-5 space-y-4 sm:space-y-5 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-3">
            <div className="flex items-center gap-2">
              <Terminal size={15} className="text-ok shrink-0" />
              <h1 className="mono text-xs sm:text-sm font-bold tracking-wide text-text uppercase">
                {t("Self-OSINT & Data Leak Scanner", "Pemindai Kebocoran Data Self-OSINT")}
              </h1>
            </div>
            <div className="hidden md:flex flex-wrap items-center gap-2 mono text-[10.5px]">
              <span className="px-2 py-0.5 rounded border border-line-2 text-muted">
                Dorking:{" "}
                <strong
                  className={
                    session?.capabilities.dorkingProvider &&
                    session?.capabilities.dorkingProvider !== "unconfigured"
                      ? "text-ok"
                      : "text-warn"
                  }
                >
                  {session?.capabilities.dorkingProvider === "unconfigured"
                    ? "SET SERPER/BRAVE KEY"
                    : session?.capabilities.dorkingProvider?.toUpperCase() || "CHECKING..."}
                </strong>
              </span>
              <span className="px-2 py-0.5 rounded border border-line-2 text-muted">
                Breach: <strong className="text-ok">XPOSEDORNOT + HIBP</strong>
              </span>
              <span className="px-2 py-0.5 rounded border border-line-2 text-muted">
                Footprint: <strong className="text-ok">7 LIVE APIS</strong>
              </span>
            </div>
          </div>

          {/* Clean 2-Tab Mode Switcher (No duplicate checkboxes) */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
            <button
              type="button"
              onClick={() => setFullNameEnabled(false)}
              className={`p-3.5 rounded border text-left transition-colors cursor-pointer ${
                !fullNameEnabled
                  ? "border-ok bg-ok/10 text-text"
                  : "border-line-2 bg-bg/50 text-muted hover:border-line"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-ok text-[13px]">
                  {t("1. Quick Scan (No OTP)", "1. Cek Cepat (Tanpa OTP)")}
                </span>
                {!fullNameEnabled && (
                  <span className="mono text-[10px] px-1.5 py-0.5 bg-ok text-black font-bold rounded shrink-0">
                    {t("SELECTED", "AKTIF")}
                  </span>
                )}
              </div>
              <p className="text-muted mt-1 leading-relaxed text-[11.5px]">
                {t(
                  "Check email data breaches & username/GitHub leaks immediately.",
                  "Cek kebocoran email (breach) & akun username langsung tanpa kode OTP."
                )}
              </p>
            </button>

            <button
              type="button"
              onClick={() => setFullNameEnabled(true)}
              className={`p-3.5 rounded border text-left transition-colors cursor-pointer ${
                fullNameEnabled
                  ? "border-warn bg-warn/10 text-text"
                  : "border-line-2 bg-bg/50 text-muted hover:border-line"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-warn text-[13px]">
                  {t("2. Full-Name Document Dork (OTP)", "2. Cek Nama Lengkap & PDF/NIK (OTP)")}
                </span>
                {fullNameEnabled && (
                  <span className="mono text-[10px] px-1.5 py-0.5 bg-warn text-black font-bold rounded shrink-0">
                    {t("SELECTED", "AKTIF")}
                  </span>
                )}
              </div>
              <p className="text-muted mt-1 leading-relaxed text-[11.5px]">
                {t(
                  "Find leaked public PDFs/Excel/NIK rosters under your full name (email OTP required).",
                  "Cari file PDF/Excel/NIK publik atas nama lengkapmu (verifikasi OTP email)."
                )}
              </p>
            </button>
          </div>

          {/* MODE 1: QUICK SCAN — Clean 2-input default */}
          {!fullNameEnabled && (
            <div className="grid gap-3.5 sm:grid-cols-2">
              <div className="min-w-0">
                <label htmlFor="zt-quick-email" className="label block mb-1.5">
                  {t("Email Address", "Alamat Email")}
                </label>
                <input
                  id="zt-quick-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder={t("you@gmail.com", "emailkamu@gmail.com")}
                  className="field"
                />
                <p className="text-[11.5px] text-muted mt-1">
                  {t(
                    "Checks XposedOrNot breaches (Tokopedia, etc.) & Gravatar",
                    "Cek riwayat data breach (Tokopedia, dll.) & Gravatar"
                  )}
                </p>
              </div>

              <div className="min-w-0">
                <label htmlFor="zt-quick-user" className="label block mb-1.5">
                  {t("Username / Handle (Optional)", "Username / Akun (Opsional)")}
                </label>
                <input
                  id="zt-quick-user"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder={t("e.g. torvalds (handle, not full name)", "misal: budi99 (username, bukan nama lengkap)")}
                  className="field"
                />
                <p className="text-[11.5px] text-muted mt-1">
                  {t(
                    "Checks GitHub commit email leaks, GitLab, Reddit, HN, npm, Keybase",
                    "Cek bocoran email GitHub commit, GitLab, Reddit, HN, npm, Keybase"
                  )}
                </p>
                {username.trim().includes(" ") && (
                  <button
                    type="button"
                    onClick={() => {
                      setFullName(username.trim());
                      setUsername("");
                      setFullNameEnabled(true);
                    }}
                    className="mt-2 w-full text-left px-2.5 py-2 rounded border border-warn/50 bg-warn/10 text-warn text-[11.5px] font-medium hover:bg-warn/15 transition-colors cursor-pointer"
                  >
                    {t(
                      `Looks like a full name ("${username.trim()}") — click here to switch to Full-Name Dork (Tab 2) →`,
                      `Terlihat seperti Nama Lengkap ("${username.trim()}") — klik di sini untuk pindah ke Cek Nama Lengkap (Tab 2) →`
                    )}
                  </button>
                )}
              </div>
            </div>
          )}

          {/* MODE 2: FULL-NAME DORKING — Straight Step 1 -> Step 2 -> Step 3 flow */}
          {fullNameEnabled && (
            <div
              className={`rounded border p-3.5 sm:p-4 space-y-3.5 ${
                isOwnershipValid ? "border-ok/50 bg-ok/5" : "border-warn/50 bg-warn/5"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="mono text-[11px] font-bold uppercase tracking-wide text-text">
                  {t("Step 1 & 2 · Verify Your Name + Email in T3 TEE", "Langkah 1 & 2 · Verifikasi Nama + Email di T3 TEE")}
                </span>
                {isOwnershipValid ? (
                  <span className="mono text-[10.5px] text-ok inline-flex items-center gap-1.5 px-2 py-0.5 rounded border border-ok/40 bg-ok/10">
                    <ShieldCheck size={13} /> {t("Verified", "Terverifikasi")}: {ownershipGrantHash!.slice(0, 12)}…
                  </span>
                ) : (
                  <span className="mono text-[10.5px] text-warn inline-flex items-center gap-1">
                    <KeyRound size={12} /> {t("Anti-Doxxing Lock", "Kunci Anti-Doxxing")}
                  </span>
                )}
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="min-w-0">
                  <label htmlFor="zt-full-name" className="label block mb-1">
                    {t("1. Your Full Name", "1. Nama Lengkap Kamu")}
                  </label>
                  <input
                    id="zt-full-name"
                    type="text"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder={t("e.g. Budi Santoso", "misal: Budi Santoso")}
                    className="field"
                  />
                </div>

                <div className="min-w-0">
                  <label htmlFor="zt-deep-email" className="label block mb-1">
                    {t("2. Email Containing Your Name", "2. Email yang Ada Unsur Namamu")}
                  </label>
                  <input
                    id="zt-deep-email"
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder={t("e.g. budi.santoso@gmail.com", "misal: budi.santoso@gmail.com")}
                    className="field"
                  />
                </div>
              </div>

              {!isOwnershipValid ? (
                <div className="grid gap-2.5 sm:grid-cols-12 items-center pt-1">
                  <div className="sm:col-span-5">
                    <button
                      type="button"
                      disabled={ownershipBusy}
                      onClick={handleRequestOtp}
                      className="btn w-full min-h-[44px]"
                    >
                      <KeyRound size={13} />
                      {ownershipBusy
                        ? t("Sending OTP...", "Mengirim OTP...")
                        : otpRequested
                          ? t("Resend OTP Code", "Kirim Ulang Kode OTP")
                          : t("3. Send OTP to Email", "3. Kirim Kode OTP ke Email")}
                    </button>
                  </div>

                  <div className="sm:col-span-7 flex gap-2">
                    <input
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      value={otpInput}
                      onChange={(e) => setOtpInput(e.target.value)}
                      placeholder={t("6-digit OTP", "Kode 6 digit")}
                      className="field min-w-0 flex-1"
                    />
                    <button
                      type="button"
                      disabled={ownershipBusy || otpInput.trim().length < 6}
                      onClick={handleVerifyOtp}
                      className="btn btn-primary min-h-[44px] shrink-0"
                    >
                      {t("Verify", "Verifikasi")}
                    </button>
                  </div>
                </div>
              ) : (
                <div className="mono text-xs text-ok">
                  {t(
                    "Verified in WASM enclave. Public PDF/Excel/Cloud/NIK dorking unlocked. Click Run Audit below.",
                    "Terverifikasi di enclave WASM. Scan PDF/Excel/Cloud/NIK terbuka. Langsung klik Jalankan Audit di bawah."
                  )}
                </div>
              )}

              {(ownershipMsg || sandboxOtpHint) && (
                <div className="mono text-xs text-muted border-t border-line pt-2 flex flex-wrap items-center justify-between gap-2 break-words">
                  <span>{ownershipMsg}</span>
                  {sandboxOtpHint && (
                    <span className="text-warn">
                      [Dev Sandbox OTP Preview: <strong>{sandboxOtpHint}</strong>:{" "}
                      {t(
                        "set GMAIL_USER + GMAIL_APP_PASSWORD for live inbox delivery",
                        "isi GMAIL_USER + GMAIL_APP_PASSWORD untuk kirim ke inbox email asli"
                      )}
                      ]
                    </span>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Collapsible Optional Fields (Domain, Password k-Anonymity, + Username in Mode 2) */}
          <div className="border-t border-line pt-3">
            <button
              type="button"
              onClick={() => setShowOptionalFields((v) => !v)}
              className="mono text-[11px] text-muted hover:text-ok inline-flex items-center gap-1.5 cursor-pointer"
            >
              {showOptionalFields ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
              {t(
                "Optional: Add Domain, Password Check (k-Anonymity)" + (fullNameEnabled ? " & Username" : ""),
                "Opsional: Tambah Domain, Cek Password (k-Anonymity)" + (fullNameEnabled ? " & Username" : "")
              )}
            </button>

            {showOptionalFields && (
              <div className="mt-3 grid gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
                {fullNameEnabled && (
                  <div className="min-w-0">
                    <label htmlFor="zt-opt-user" className="label block mb-1.5">
                      {t("Username / Handle (Optional)", "Username / Akun (Opsional)")}
                    </label>
                    <input
                      id="zt-opt-user"
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder={t("e.g. torvalds", "misal: budi99")}
                      className="field"
                    />
                  </div>
                )}

                <div className="min-w-0">
                  <label htmlFor="zt-opt-domain" className="label block mb-1.5">
                    {t("Personal / Business Domain", "Domain Pribadi / Bisnis")}
                  </label>
                  <input
                    id="zt-opt-domain"
                    type="text"
                    value={domain}
                    onChange={(e) => setDomain(e.target.value)}
                    placeholder={t("example.com", "contoh.id")}
                    className="field"
                  />
                  <p className="text-[11px] text-muted mt-1">
                    {t("crt.sh subdomains & SPF/DMARC audit", "Subdomain crt.sh & audit SPF/DMARC")}
                  </p>
                </div>

                <div className="min-w-0">
                  <label htmlFor="zt-opt-pwd" className="label block mb-1.5">
                    {t("Password Leak Check (Local SHA-1)", "Cek Kebocoran Password (SHA-1 Lokal)")}
                  </label>
                  <div className="relative">
                    <input
                      id="zt-opt-pwd"
                      type={showPassword ? "text" : "password"}
                      value={passwordCandidate}
                      onChange={(e) => void handlePasswordChange(e.target.value)}
                      placeholder={t("Hashed locally in browser", "Di-hash lokal di browser")}
                      className="field !pr-9"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-dim hover:text-text"
                      aria-label="Toggle password visibility"
                    >
                      {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                  </div>
                  <p className="text-[11px] text-muted mt-1">
                    {kanonPrefixPreview ? (
                      <>
                        {t("Only 5-char prefix ", "Hanya prefix 5-char ")}
                        <code className="mono text-ok">{kanonPrefixPreview}*****</code>
                        {t(" sent to HIBP", " dikirim ke HIBP")}
                      </>
                    ) : (
                      t("Never leaves your browser", "Password asli tidak pernah dikirim keluar")
                    )}
                  </p>
                </div>
              </div>
            )}
          </div>

          {/* Action Buttons */}
          <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center sm:justify-between gap-3 pt-1">
            <div className="flex flex-col sm:flex-row sm:flex-wrap items-stretch sm:items-center gap-2">
              <button
                type="button"
                disabled={
                  scanning ||
                  sessionLoading ||
                  (fullNameEnabled && !isOwnershipValid)
                }
                onClick={() => void executeScan(false)}
                className="btn btn-primary min-h-[44px] w-full sm:w-auto justify-center !px-5 !py-2.5"
              >
                <Search size={14} />
                {scanning
                  ? t(
                      "Scanning & Scrubbing PII in TEE...",
                      "Memindai & Menyensor PII di TEE..."
                    )
                  : fullNameEnabled
                    ? isOwnershipValid
                      ? t("Run Full-Name + OSINT Audit", "Jalankan Audit Nama + OSINT")
                      : t("Verify OTP Above First", "Verifikasi OTP di Atas Dulu")
                    : t("Run Quick Audit Now", "Mulai Cek Sekarang")}
              </button>

              {fullNameEnabled && fullName.trim() && email.trim() && (
                <button
                  type="button"
                  disabled={scanning}
                  onClick={() => void executeScan(true)}
                  className="btn min-h-[44px] w-full sm:w-auto justify-center !py-2.5 text-muted"
                  title={t(
                    "Demonstrate T3 TEE cryptographic refusal when a caller attempts full-name dorking without a valid self-ownership grant",
                    "Demonstrasikan penolakan kriptografis T3 TEE jika pihak ketiga mencoba men-dork nama tanpa bukti kepemilikan"
                  )}
                >
                  <ShieldAlert size={13} className="text-crit" />{" "}
                  {t("Test Anti-Doxxing Block", "Uji Blokir Anti-Doxxing")}
                </button>
              )}
            </div>

            <span className="mono text-[10.5px] text-dim text-center sm:text-right">
              100% Real Public APIs · 0% Mock · 0% PII Stored
            </span>
          </div>

          {walletNotice && (
            <div className="rounded border border-info/40 bg-info/10 p-3 flex items-center justify-between gap-2.5 mono text-xs text-info">
              <span>{walletNotice}</span>
              <button
                type="button"
                onClick={() => setWalletNotice(null)}
                className="text-muted hover:text-text shrink-0 cursor-pointer"
              >
                ✕
              </button>
            </div>
          )}

          {scanError && (
            <div className="rounded border border-crit/50 bg-crit/10 p-3.5 flex items-start gap-2.5 mono text-xs text-crit">
              <AlertTriangle size={15} className="shrink-0 mt-0.5" />
              <div className="break-words">{scanError}</div>
            </div>
          )}
        </section>

        {/* Architecture Strip (Compact, placed BELOW the form so users act immediately) */}
        <section className="grid gap-3 sm:grid-cols-3">
          <div className="panel p-3.5 flex items-start gap-3">
            <ShieldCheck size={17} className="text-ok shrink-0 mt-0.5" />
            <div>
              <div className="text-[13px] font-semibold text-text">
                1. Anti-Doxxing Self-Ownership Gate
              </div>
              <p className="text-xs text-muted mt-0.5 leading-relaxed">
                {t(
                  "Full-Name Google Dorking is cryptographically locked inside T3 TEE. One-time codes are verified in WASM and immediately purged.",
                  "Full-Name Google Dorking dikunci secara kriptografis di T3 TEE. Kode OTP divalidasi di WASM lalu langsung dimusnahkan."
                )}
              </p>
            </div>
          </div>
          <div className="panel p-3.5 flex items-start gap-3">
            <Cpu size={17} className="text-info shrink-0 mt-0.5" />
            <div>
              <div className="text-[13px] font-semibold text-text">
                2. Zero-Exposure WASM PII Scrubbing
              </div>
              <p className="text-xs text-muted mt-0.5 leading-relaxed">
                {t(
                  "16-digit National IDs, phone numbers, commit emails & secrets are redacted inside ",
                  "NIK 16-digit, No. HP, email commit, & token disensor di dalam kontrak Rust "
                )}
                <code className="mono text-info">z:&lt;tid&gt;:zerotrace-enclave</code>.
              </p>
            </div>
          </div>
          <div className="panel p-3.5 flex items-start gap-3">
            <Lock size={17} className="text-ok shrink-0 mt-0.5" />
            <div>
              <div className="text-[13px] font-semibold text-text">
                3. Separated AI Reasoning (0% Raw PII)
              </div>
              <p className="text-xs text-muted mt-0.5 leading-relaxed">
                {t(
                  "The AI Security Analyst receives only sanitized enclave tokens (",
                  "LLM Security Analyst hanya menerima graf token tersanitasi ("
                )}
                <code className="mono">[VERIFIED_SUBJECT]</code>
                {t(
                  ") + a 32-byte Merkle SHA-256 receipt.",
                  ") + bukti Merkle SHA-256."
                )}
              </p>
            </div>
          </div>
        </section>

        {/* ================================================================= */}
        {/* AUDIT RESULTS: 5 CONCRETE OUTPUTS                                 */}
        {/* ================================================================= */}
        {audit && (
          <div className="space-y-6">
            {/* OUTPUT 1: Digital Exposure Score (0-100) & T3 Enclave Attestation Receipt */}
            <section className="grid gap-4 lg:grid-cols-12">
              <div className="lg:col-span-5 panel p-5 flex flex-col justify-between gap-4">
                <div className="flex items-center justify-between">
                  <span className="label">1 · Digital Exposure Score</span>
                  {audit.evaluation.doxxing_chain_detected ? (
                    <span className="mono text-[10.5px] px-2 py-0.5 rounded border border-crit/50 bg-crit/10 text-crit font-semibold">
                      DOXXING CHAIN DETECTED
                    </span>
                  ) : (
                    <span className="mono text-[10.5px] px-2 py-0.5 rounded border border-ok/40 bg-ok/10 text-ok">
                      NO DOXXING BRIDGE
                    </span>
                  )}
                </div>

                <div className="flex items-center justify-between gap-4 my-1">
                  <div>
                    <div className="flex items-baseline gap-2">
                      <span
                        className={`mono text-6xl font-bold leading-none ${
                          liveScore >= 60
                            ? "text-crit"
                            : liveScore >= 35
                              ? "text-warn"
                              : "text-ok"
                        }`}
                      >
                        {liveScore}
                      </span>
                      <span className="mono text-lg text-dim">/100</span>
                    </div>
                    {liveScore < audit.evaluation.raw_unmitigated_score && (
                      <div className="mono text-[11px] text-ok mt-1.5">
                        {t(
                          `Reduced from ${audit.evaluation.raw_unmitigated_score}/100 via ${completedRemediations.size} completed mitigations`,
                          `Turun dari ${audit.evaluation.raw_unmitigated_score}/100 berkat ${completedRemediations.size} mitigasi aktif`
                        )}
                      </div>
                    )}
                  </div>

                  <div className="text-right px-4 py-2.5 rounded border border-line-2 bg-bg">
                    <div className="label">Defense Grade</div>
                    <div className="mono text-4xl font-bold text-text mt-0.5">{liveGrade}</div>
                  </div>
                </div>

                {/* Vector Breakdown Bars */}
                <div className="space-y-2.5 pt-2 border-t border-line mono text-xs">
                  {[
                    {
                      label: "Defensive Dorking (Docs/CV/Pastes)",
                      val: audit.evaluation.vector_scores.dork_exposure,
                      max: 35,
                    },
                    {
                      label: "Breach & Password k-Anonymity",
                      val: audit.evaluation.vector_scores.breach_severity,
                      max: 30,
                    },
                    {
                      label: "Handle & Git Commit Correlation",
                      val: audit.evaluation.vector_scores.identity_correlation,
                      max: 20,
                    },
                    {
                      label: "Domain CT & SPF/DMARC Surface",
                      val: audit.evaluation.vector_scores.domain_surface,
                      max: 15,
                    },
                  ].map((v) => {
                    const pct = Math.min(100, Math.round((v.val / v.max) * 100));
                    return (
                      <div key={v.label}>
                        <div className="flex justify-between text-[11px] mb-1">
                          <span className="text-muted">{v.label}</span>
                          <span className="text-text">
                            {v.val}/{v.max}
                          </span>
                        </div>
                        <div className="h-1.5 rounded bg-line overflow-hidden">
                          <div
                            className={`h-full ${
                              pct >= 65 ? "bg-crit" : pct >= 35 ? "bg-warn" : "bg-ok"
                            }`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Cryptographic T3 Enclave Attestation Receipt */}
              <div className="lg:col-span-7 panel p-5 flex flex-col justify-between gap-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="label inline-flex items-center gap-1.5">
                    <Shield size={13} className="text-ok" /> T3 Network Enclave Attestation Receipt
                  </span>
                  <span
                    className={`mono text-[10.5px] px-2 py-0.5 rounded border ${
                      audit.receipt.live_t3n_connected
                        ? "border-ok/50 bg-ok/10 text-ok"
                        : "border-info/40 bg-info/10 text-info"
                    }`}
                  >
                    {audit.receipt.live_t3n_connected
                      ? `ATTESTED T3N TEE (${audit.receipt.environment.toUpperCase()})`
                      : "LOCAL WASM32-WASIP2 SANDBOX"}
                  </span>
                </div>

                <dl className="grid sm:grid-cols-2 gap-x-4 gap-y-2.5 mono text-xs border-y border-line py-3">
                  <div>
                    <dt className="text-dim text-[10.5px]">TENANT DID</dt>
                    <dd className="text-text truncate" title={audit.receipt.tenant_did}>
                      {audit.receipt.tenant_did}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-dim text-[10.5px]">CALLER DID</dt>
                    <dd className="text-text truncate" title={audit.receipt.caller_did}>
                      {audit.receipt.caller_did}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-dim text-[10.5px]">ENCLAVE CONTRACT (WASM32-WASIP2)</dt>
                    <dd
                      className="text-info truncate"
                      title={audit.receipt.contract_canonical_name}
                    >
                      {audit.receipt.contract_canonical_name}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-dim text-[10.5px]">LEDGER SEQ_NO &amp; TIMESTAMP</dt>
                    <dd className="text-text">
                      #{audit.receipt.seq_no} ·{" "}
                      {new Date(audit.receipt.timestamp_secs * 1000).toISOString().slice(0, 19)}Z
                    </dd>
                  </div>
                  <div className="sm:col-span-2">
                    <dt className="text-dim text-[10.5px]">
                      CCF MERKLE CLAIMS DIGEST (kv_store::set_claims_digest SHA-256)
                    </dt>
                    <dd className="text-ok break-all">
                      {audit.receipt.claims_digest_sha256}
                    </dd>
                  </div>
                  <div className="sm:col-span-2">
                    <dt className="text-dim text-[10.5px]">COMPILED WASM COMPONENT SHA-256</dt>
                    <dd className="text-muted break-all">{audit.receipt.wasm_sha256}</dd>
                  </div>
                </dl>

                {/* PII Redaction Counter Pills */}
                <div className="flex flex-wrap items-center justify-between gap-2 mono text-[11px]">
                  <span className="text-muted">
                    WASM PII Scrubbed:{" "}
                    <strong className="text-ok">{totalScrubbedCount} tokens</strong> (ID:{" "}
                    {audit.evaluation.redaction_stats.national_ids_masked} · Phone:{" "}
                    {audit.evaluation.redaction_stats.phones_masked} · Email:{" "}
                    {audit.evaluation.redaction_stats.emails_masked} · Secret:{" "}
                    {audit.evaluation.redaction_stats.secrets_masked} · Name→Token:{" "}
                    {audit.evaluation.redaction_stats.subject_names_tokenized})
                  </span>
                  {audit.receipt.t3_credits_available && (
                    <span className="text-info">
                      T3 Balance: {audit.receipt.t3_credits_available}
                    </span>
                  )}
                </div>
              </div>
            </section>

            {/* OUTPUT 3: Interactive Identity & Attack-Path Graph + Zero-PII AI Security Agent */}
            <section className="grid gap-4 lg:grid-cols-12">
              <div className="lg:col-span-7 min-w-0 panel p-4 sm:p-5">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                  <span className="label">
                    3A · Interactive Zero-Exposure Identity &amp; Attack-Path Graph
                  </span>
                  <span className="mono text-[10.5px] text-dim">
                    {t(
                      "Click any node to inspect edges & LLM token",
                      "Klik node untuk inspeksi relasi & token LLM"
                    )}
                  </span>
                </div>
                <AttackGraph
                  nodes={audit.evaluation.graph_nodes}
                  edges={audit.evaluation.graph_edges}
                />
              </div>

              <div className="lg:col-span-5 min-w-0 panel p-4 sm:p-5 flex flex-col justify-between gap-3">
                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <span className="label inline-flex items-center gap-1.5">
                      <Activity size={13} className="text-ok" /> 3B · AI Security Analyst (0%-PII)
                    </span>
                    <span className="mono text-[10px] px-1.5 py-0.5 rounded border border-ok/40 text-ok">
                      ZERO RAW PII VERIFIED
                    </span>
                  </div>

                  <p className="text-[13px] text-text leading-relaxed">
                    {audit.ai_analysis.executive_summary}
                  </p>

                  <div className="p-3 rounded border border-line-2 bg-bg text-xs text-muted leading-relaxed">
                    <div className="mono text-[10.5px] text-warn font-semibold mb-1">
                      ATTACK-CHAIN SYNTHESIS
                    </div>
                    {audit.ai_analysis.attack_chain_narrative}
                  </div>

                  <div>
                    <div className="label mb-1.5">
                      {t("Priority Agent Recommendations", "Rekomendasi Prioritas Agen")}
                    </div>
                    <ul className="space-y-1 text-xs text-muted list-disc pl-4">
                      {audit.ai_analysis.immediate_actions.map((act, idx) => (
                        <li key={idx} className="text-text/90">
                          {act}
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>

                <div className="border-t border-line pt-2.5">
                  <button
                    type="button"
                    onClick={() => setShowLlmProof((v) => !v)}
                    className="mono text-[11px] text-info hover:underline inline-flex items-center gap-1 cursor-pointer"
                  >
                    {showLlmProof ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                    {t(
                      "Inspect WASM-Sanitized 0%-PII Payload Sent to LLM",
                      "Inspeksi Payload Tersanitasi WASM yang Dikirim ke LLM"
                    )}
                  </button>
                  {showLlmProof && (
                    <pre className="mt-2 p-2.5 rounded bg-bg border border-line-2 mono text-[10.5px] text-muted overflow-x-auto max-h-44 whitespace-pre-wrap">
                      {audit.ai_analysis.sanitized_prompt_preview}
                    </pre>
                  )}
                </div>
              </div>
            </section>

            {/* OUTPUT 2: Redacted Dork & Breach Findings List */}
            <section className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="label">
                    {t(
                      `2 · Redacted Public Dork, Breach & Footprint Findings (${audit.evaluation.findings.length})`,
                      `2 · Daftar Temuan Dork, Breach & Jejak Publik Teredaksi (${audit.evaluation.findings.length})`
                    )}
                  </span>
                  {audit.vector_status.dorking.note && (
                    <p className="mono text-[11px] text-warn mt-0.5">
                      {t("Dorking Note", "Catatan Dorking")}: {audit.vector_status.dorking.note}
                    </p>
                  )}
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ["ALL", `${t("All", "Semua")} (${audit.evaluation.findings.length})`],
                      [
                        "HIGH_RISK",
                        `Critical/High (${audit.evaluation.findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length})`,
                      ],
                      ["DORK", "Dorks"],
                      ["BREACH", "Breach & Pwd"],
                      ["FOOTPRINT", "Handle & Git"],
                      ["DOMAIN", "Domain"],
                    ] as Array<[FilterTab, string]>
                  ).map(([tab, label]) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => setFilterTab(tab)}
                      className={`mono text-[11px] px-2.5 py-1 rounded border cursor-pointer ${
                        filterTab === tab
                          ? "border-ok bg-ok/15 text-ok"
                          : "border-line-2 bg-panel text-muted hover:text-text"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {filteredFindings.length === 0 ? (
                <div className="panel p-8 text-center mono text-xs text-muted">
                  {t(
                    "No public exposure findings matched this filter category.",
                    "Tidak ada temuan eksposur publik pada kategori filter ini."
                  )}
                </div>
              ) : (
                <div className="grid gap-3 md:grid-cols-2">
                  {filteredFindings.map((f) => (
                    <FindingCard key={f.id} f={f} />
                  ))}
                </div>
              )}
            </section>

            {/* OUTPUT 4: 1-Click Active Remediation & Takedown Kit */}
            <section className="space-y-2.5">
              <span className="label block">
                4 · 1-Click Active Remediation, GDPR / PDP Takedown &amp; Google De-Indexing Kit
              </span>
              <RemediationKit
                remediations={audit.evaluation.remediations}
                findings={audit.evaluation.findings}
                completed={completedRemediations}
                onToggle={toggleRemediation}
                rawScore={audit.evaluation.raw_unmitigated_score}
                identity={{ name: fullName.trim(), email: email.trim() }}
              />
            </section>

            {/* OUTPUT 5: Continuous Encrypted Watchdog (`tenant.maps`) & Viral Anonymized Share Card */}
            <section className="space-y-2.5">
              <span className="label block">
                5 · Continuous Encrypted Watchdog (tenant.maps) &amp; Anonymized Social Proof Card
              </span>
              <WatchdogAndShare
                callerDid={activeDid}
                evaluation={{
                  ...audit.evaluation,
                  exposure_score: liveScore,
                  security_grade: liveGrade,
                }}
                receipt={audit.receipt}
                completedIds={Array.from(completedRemediations)}
                selectorsSummary={[
                  Boolean(fullName.trim()) && "name",
                  Boolean(email.trim()) && "email",
                  Boolean(username.trim()) && "handle",
                  Boolean(domain.trim()) && "domain",
                ]
                  .filter(Boolean)
                  .join("+")}
              />
            </section>
          </div>
        )}
      </main>

      <footer className="border-t border-line mt-12 py-4 px-4 sm:px-6 mono text-[11px] text-dim">
        <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-2">
          <span>
            ZEROTRACE · Built on <strong className="text-muted">@terminal3/t3n-sdk</strong> &amp;{" "}
            <strong className="text-muted">wasm32-wasip2</strong> Confidential Enclave
          </span>
          <div className="flex items-center gap-4">
            <Link href="/metrics" className="hover:text-text">
              Public Traction Metrics (/metrics)
            </Link>
            <a
              href="https://docs.terminal3.io"
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-text"
            >
              docs.terminal3.io
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
