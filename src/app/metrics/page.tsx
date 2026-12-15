"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowLeft,
  Cpu,
  Fingerprint,
  Lock,
  RefreshCw,
  ShieldAlert,
  Share2,
} from "lucide-react";
import { LangSwitcher, useLang } from "@/lib/client/i18n";
import { ZeroTraceLogo } from "@/components/ZeroTraceLogo";
import type { PublicMetricsResponse } from "@/types/zerotrace";

export default function MetricsPage() {
  const { t } = useLang();
  const [data, setData] = useState<PublicMetricsResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/metrics", { cache: "no-store" });
      if (res.ok) {
        setData((await res.json()) as PublicMetricsResponse);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return (
    <main className="min-h-screen px-4 py-6 sm:px-6 max-w-6xl mx-auto w-full flex flex-col gap-6">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-line pb-4">
        <div className="flex items-center gap-3">
          <Link href="/" title="ZeroTrace Homepage">
            <ZeroTraceLogo size={34} />
          </Link>
          <Link href="/" className="btn !py-1.5 !px-2.5">
            <ArrowLeft size={13} /> Home
          </Link>
          <Link href="/console" className="btn btn-primary !py-1.5 !px-3">
            {t("Scan My Footprint", "Cek Jejak Saya")}
          </Link>
          <div>
            <div className="mono text-sm font-bold tracking-wider text-text">
              ZEROTRACE // PUBLIC ENCLAVE TELEMETRY
            </div>
            <div className="mono text-[11px] text-dim">
              {t(
                "Real-Time 0%-PII Adoption & Terminal 3 TEE Verification Dashboard (DoraHacks Judges View)",
                "Dashboard Adopsi Real-Time 0%-PII & Verifikasi TEE Terminal 3 (Tampilan Juri DoraHacks)"
              )}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {data && (
            <span
              className={`mono text-[11px] px-2.5 py-1 rounded border ${
                data.live_t3n_connected
                  ? "border-ok/50 bg-ok/10 text-ok"
                  : "border-warn/50 bg-warn/10 text-warn"
              }`}
            >
              {data.live_t3n_connected
                ? `LIVE T3N (${data.environment.toUpperCase()})`
                : "LOCAL WASM SANDBOX (SET T3N_API_KEY FOR LIVE CLUSTER)"}
            </span>
          )}
          <LangSwitcher />
          <button type="button" onClick={refresh} disabled={loading} className="btn !py-1.5">
            <RefreshCw size={13} className={loading ? "animate-spin" : ""} /> Refresh
          </button>
        </div>
      </header>

      {!data ? (
        <div className="panel p-10 text-center mono text-xs text-muted">
          {t(
            "Loading cryptographic telemetry from enclave...",
            "Memuat telemetri kriptografis dari enclave..."
          )}
        </div>
      ) : (
        <>
          {/* Primary Traction KPIs (80% Judging Weight) */}
          <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <div className="panel p-4">
              <div className="flex items-center justify-between">
                <span className="label">Unique T3 DIDs Audited</span>
                <Fingerprint size={15} className="text-ok" />
              </div>
              <div className="mono text-3xl font-bold text-text mt-2">
                {data.metrics.unique_dids_audited.toLocaleString()}
              </div>
              <div className="mono text-[11px] text-dim mt-1">
                Unique <code className="text-info">did:t3n:&lt;40-hex&gt;</code>{" "}
                {t("identities (salted commitments)", "identitas unik (komitmen ter-hash)")}
              </div>
            </div>

            <div className="panel p-4">
              <div className="flex items-center justify-between">
                <span className="label">WASM TEE Contract Executions</span>
                <Cpu size={15} className="text-info" />
              </div>
              <div className="mono text-3xl font-bold text-text mt-2">
                {data.metrics.total_wasm_executions.toLocaleString()}
              </div>
              <div className="mono text-[11px] text-dim mt-1">
                Ledger seq_no #{data.metrics.last_execution_seq_no} ·{" "}
                <code className="text-text">wasm32-wasip2</code>
              </div>
            </div>

            <div className="panel p-4">
              <div className="flex items-center justify-between">
                <span className="label">PII Tokens Scrubbed in Enclave</span>
                <Lock size={15} className="text-ok" />
              </div>
              <div className="mono text-3xl font-bold text-ok mt-2">
                {data.metrics.total_pii_tokens_scrubbed.toLocaleString()}
              </div>
              <div className="mono text-[11px] text-dim mt-1">
                {t(
                  "National IDs, phones, emails & API secrets masked before AI reasoning",
                  "NIK, No. HP, Email & API Secrets disensor sebelum penalaran AI"
                )}
              </div>
            </div>

            <div className="panel p-4">
              <div className="flex items-center justify-between">
                <span className="label">Public Exposure Vectors Detected</span>
                <Activity size={15} className="text-warn" />
              </div>
              <div className="mono text-3xl font-bold text-text mt-2">
                {data.metrics.total_exposures_detected.toLocaleString()}
              </div>
              <div className="mono text-[11px] text-dim mt-1">
                {t(
                  "Live dorks, data breaches, Git commit leaks & domain findings",
                  "Temuan dork nyata, breach, bocoran git commit & domain"
                )}
              </div>
            </div>

            <div className="panel p-4">
              <div className="flex items-center justify-between">
                <span className="label">Active Encrypted Watchdogs</span>
                <Lock size={15} className="text-info" />
              </div>
              <div className="mono text-3xl font-bold text-text mt-2">
                {data.metrics.active_encrypted_watchdogs.toLocaleString()}
              </div>
              <div className="mono text-[11px] text-dim mt-1">
                {t("Sealed in SelfOnly ", "Disimpan di SelfOnly ")}
                <code className="text-info">tenant.maps</code>
              </div>
            </div>

            <div className="panel p-4">
              <div className="flex items-center justify-between">
                <span className="label">Anti-Doxxing Blocks &amp; Viral Shares</span>
                <ShieldAlert size={15} className="text-crit" />
              </div>
              <div className="flex items-baseline gap-4 mt-2">
                <div>
                  <span className="mono text-3xl font-bold text-crit">
                    {data.metrics.anti_doxxing_blocks}
                  </span>
                  <span className="mono text-[11px] text-dim ml-1.5">blocked</span>
                </div>
                <div className="text-line-2">/</div>
                <div className="inline-flex items-baseline gap-1.5">
                  <Share2 size={13} className="text-ok" />
                  <span className="mono text-2xl font-bold text-ok">
                    {data.metrics.social_shares_generated}
                  </span>
                  <span className="mono text-[11px] text-dim">shares</span>
                </div>
              </div>
              <div className="mono text-[11px] text-dim mt-1">
                {t(
                  "Unverified 3rd-party dorks refused by TEE · 0%-PII cards shared",
                  "Dork pihak ketiga tanpa izin ditolak TEE · kartu 0%-PII dibagikan"
                )}
              </div>
            </div>
          </section>

          {/* Terminal 3 Credit Metering & Contract Attestation Specification */}
          <section className="grid gap-4 lg:grid-cols-2">
            <div className="panel p-5 space-y-3">
              <div className="label">T3 Network Enclave &amp; WASM Artifact Identity</div>
              <dl className="mono text-xs space-y-2.5">
                <div className="flex flex-col gap-0.5 border-b border-line pb-2">
                  <dt className="text-dim">Operator Tenant DID</dt>
                  <dd className="text-text break-all">{data.tenant_did}</dd>
                </div>
                <div className="flex flex-col gap-0.5 border-b border-line pb-2">
                  <dt className="text-dim">Canonical Tenant Contract Namespace</dt>
                  <dd className="text-info break-all">{data.contract_canonical_name}</dd>
                </div>
                <div className="flex flex-col gap-0.5 border-b border-line pb-2">
                  <dt className="text-dim">Compiled WASI Preview 2 Binary (zerotrace_enclave.wasm)</dt>
                  <dd className="text-ok break-all">sha256:{data.wasm_binary_sha256}</dd>
                  <dd className="text-dim">
                    {(data.wasm_binary_size_bytes / 1024).toFixed(1)} KB · host:interfaces@2.4.0 + host:tenant@2.0.0
                  </dd>
                </div>
                <div className="flex flex-col gap-0.5">
                  <dt className="text-dim">Encrypted Tenant Maps (ACL Scoped to Enclave Contract ID)</dt>
                  <dd className="text-muted break-all">
                    • {data.contract_canonical_name.replace(/:[^:]+$/, ":zerotrace_grants")}
                    <br />• {data.contract_canonical_name.replace(/:[^:]+$/, ":zerotrace_challenges")}
                    <br />• {data.contract_canonical_name.replace(/:[^:]+$/, ":zerotrace_watchdog")}
                    <br />• {data.contract_canonical_name.replace(/:[^:]+$/, ":zerotrace_metrics")}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="panel p-5 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="label">T3N Platform Credit Consumption &amp; Privacy Guarantee</div>
                {data.t3_credit_telemetry ? (
                  <div className="grid grid-cols-2 gap-3 mono text-xs">
                    <div className="p-3 rounded border border-line-2 bg-bg">
                      <div className="text-dim">Available Credits</div>
                      <div className="text-lg font-bold text-ok mt-1">
                        {data.t3_credit_telemetry.available_tokens} T3
                      </div>
                    </div>
                    <div className="p-3 rounded border border-line-2 bg-bg">
                      <div className="text-dim">Metered Invocations (Recent)</div>
                      <div className="text-lg font-bold text-text mt-1">
                        {data.t3_credit_telemetry.recent_charges_count} tx
                      </div>
                    </div>
                    <div className="col-span-2 p-3 rounded border border-line-2 bg-bg">
                      <div className="text-dim">Last Settled Token Ledger Sequence</div>
                      <div className="text-text mt-0.5">
                        seq_no #{data.t3_credit_telemetry.last_settled_seq_no}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="p-3.5 rounded border border-line-2 bg-bg mono text-xs text-muted leading-relaxed">
                    {t("Configure ", "Tambahkan ")}
                    <code className="text-text">T3N_API_KEY</code>{" "}
                    {t("from ", "dari ")}
                    <a
                      href="https://www.terminal3.io/claim-page"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-info underline"
                    >
                      terminal3.io/claim-page
                    </a>{" "}
                    {t("and run ", "lalu jalankan ")}
                    <code className="text-ok">npm run t3:deploy</code>{" "}
                    {t(
                      "to stream live T3N credit balance and metered WASM fuel telemetry.",
                      "untuk menampilkan saldo kredit T3N live & penagihan fuel WASM secara real-time."
                    )}
                  </div>
                )}

                <div className="p-3.5 rounded border border-ok/30 bg-ok/5 text-xs text-muted leading-relaxed">
                  <strong className="text-text">Zero-PII Telemetry Architecture:</strong>{" "}
                  {t(
                    "This /metrics dashboard reads exclusively anonymized aggregate counters from ",
                    "Halaman /metrics ini hanya membaca counter agregat anonim dari "
                  )}
                  <code className="mono text-info">z:&lt;tid&gt;:zerotrace_metrics</code>.{" "}
                  {t(
                    "No user names, emails, handles, domains, or OSINT findings are ever stored outside the user's own session.",
                    "Tidak ada nama, email, username, domain, atau temuan OSINT pengguna yang pernah disimpan di luar sesi pengguna."
                  )}
                </div>
              </div>

              <div className="mono text-[11px] text-dim">
                Last enclave state update:{" "}
                {data.metrics.last_updated_secs
                  ? new Date(data.metrics.last_updated_secs * 1000).toISOString()
                  : "No executions yet"}
              </div>
            </div>
          </section>
        </>
      )}
    </main>
  );
}
