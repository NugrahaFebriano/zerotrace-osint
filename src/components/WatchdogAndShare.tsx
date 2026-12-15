"use client";

import { useEffect, useState } from "react";
import { Bell, Check, Download, Lock, Send, Share2 } from "lucide-react";
import { useLang } from "@/lib/client/i18n";
import type { EnclaveEvaluation, T3EnclaveReceipt } from "@/types/zerotrace";

export function WatchdogAndShare({
  callerDid,
  evaluation,
  receipt,
  completedIds,
  selectorsSummary,
}: {
  callerDid: string;
  evaluation: EnclaveEvaluation;
  receipt: T3EnclaveReceipt;
  completedIds: string[];
  selectorsSummary: string;
}) {
  const { t } = useLang();
  const [enabled, setEnabled] = useState(false);
  const [intervalHours, setIntervalHours] = useState(24);
  const [threshold, setThreshold] = useState(35);
  const [telegramChatId, setTelegramChatId] = useState("");
  const [mapNamespace, setMapNamespace] = useState(
    receipt.contract_canonical_name.replace(/:[^:]+$/, ":zerotrace_watchdog")
  );
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [copiedShare, setCopiedShare] = useState(false);

  useEffect(() => {
    if (!callerDid) return;
    let active = true;
    fetch(`/api/t3/watchdog?callerDid=${encodeURIComponent(callerDid)}`)
      .then((r) => r.json())
      .then((data) => {
        if (!active || !data) return;
        if (data.map_namespace) setMapNamespace(data.map_namespace);
        if (data.watchdog) {
          setEnabled(Boolean(data.watchdog.enabled));
          setIntervalHours(Number(data.watchdog.interval_hours || 24));
          setThreshold(Number(data.watchdog.alert_threshold ?? 35));
          if (data.watchdog.telegram_chat_id) {
            setTelegramChatId(String(data.watchdog.telegram_chat_id));
          }
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [callerDid]);

  const totalScrubbed =
    evaluation.redaction_stats.national_ids_masked +
    evaluation.redaction_stats.phones_masked +
    evaluation.redaction_stats.emails_masked +
    evaluation.redaction_stats.secrets_masked +
    evaluation.redaction_stats.subject_names_tokenized;

  const queryParams = new URLSearchParams({
    score: String(evaluation.exposure_score),
    grade: evaluation.security_grade,
    findings: String(evaluation.findings.length),
    scrubbed: String(totalScrubbed),
    digest: receipt.claims_digest_sha256.slice(0, 20),
    chain: evaluation.doxxing_chain_detected ? "1" : "0",
  }).toString();

  const ogImageUrl = `/api/og?${queryParams}`;

  const getShareLandingUrl = () => {
    const origin =
      typeof window !== "undefined" ? window.location.origin : "http://localhost:3000";
    return `${origin}/share?${queryParams}`;
  };

  const shareText = `My digital footprint scored ${evaluation.exposure_score}/100 (Defense Grade ${evaluation.security_grade}) on ZeroTrace — ${evaluation.findings.length} public vectors audited & ${totalScrubbed} PII tokens scrubbed inside @terminal3io Confidential WASM TEE (0% raw data exposed). Audit yours:`;

  const recordShareEvent = () => {
    fetch("/api/metrics", { method: "POST" }).catch(() => {});
  };

  const handleSaveWatchdog = async (sendPing = false) => {
    setSaving(true);
    setStatusMsg(null);
    try {
      const res = await fetch("/api/t3/watchdog", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          callerDid,
          enabled,
          intervalHours,
          alertThreshold: threshold,
          telegramChatId: telegramChatId.trim() || undefined,
          selectorsSummary,
          completedRemediationIds: completedIds,
          lastExposureScore: evaluation.exposure_score,
          sendTelegramTestPing: sendPing,
        }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || "Failed to save watchdog");
      if (json.map_namespace) setMapNamespace(json.map_namespace);
      setStatusMsg(
        json.telegram_note ||
          t(
            `Sealed in encrypted map ${json.map_namespace || mapNamespace}`,
            `Tersimpan terenkripsi di ${json.map_namespace || mapNamespace}`
          )
      );
    } catch (e) {
      setStatusMsg(`${t("Error", "Gagal")}: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="grid gap-4 lg:grid-cols-5">
      {/* Left: Continuous Encrypted Watchdog (`tenant.maps`) */}
      <div className="lg:col-span-2 panel p-4 flex flex-col justify-between gap-4">
        <div>
          <div className="flex items-center justify-between gap-2 mb-2">
            <span className="label inline-flex items-center gap-1.5">
              <Lock size={12} className="text-ok" /> Continuous Encrypted Watchdog
            </span>
            <span className="mono text-[10.5px] text-ok px-1.5 py-0.5 border border-ok/40 rounded">
              tenant.maps
            </span>
          </div>

          <p className="text-xs text-muted leading-relaxed">
            {t(
              "Store periodic monitoring commitments inside private keyspace ",
              "Simpan komitmen pemantauan berkala di ruang kunci privat "
            )}
            <code className="mono text-info break-all">{mapNamespace}</code>
            {t(
              " gated exclusively to your own DID (SelfOnly).",
              " yang hanya dapat diakses oleh DID Anda sendiri (SelfOnly)."
            )}
          </p>

          <div className="mt-4 space-y-3">
            <label className="flex items-center justify-between gap-3 p-2.5 rounded border border-line-2 bg-bg cursor-pointer">
              <span className="text-xs font-medium text-text">
                {t("Enable Periodic Watchdog in T3 TEE", "Aktifkan Watchdog Berkala di T3 TEE")}
              </span>
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                className="h-4 w-4 accent-emerald-500"
              />
            </label>

            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="label block mb-1">{t("Scan Cadence", "Interval Scan")}</label>
                <select
                  value={intervalHours}
                  onChange={(e) => setIntervalHours(Number(e.target.value))}
                  className="field !py-1.5 !text-xs"
                >
                  <option value={6}>{t("Every 6 hours", "Setiap 6 jam")}</option>
                  <option value={12}>{t("Every 12 hours", "Setiap 12 jam")}</option>
                  <option value={24}>{t("Every 24 hours", "Setiap 24 jam")}</option>
                  <option value={72}>{t("Every 3 days", "Setiap 3 hari")}</option>
                  <option value={168}>{t("Weekly (168h)", "Mingguan (168j)")}</option>
                </select>
              </div>
              <div>
                <label className="label block mb-1">{t("Alert Threshold", "Threshold Alert")}</label>
                <input
                  type="number"
                  min={5}
                  max={95}
                  value={threshold}
                  onChange={(e) => setThreshold(Number(e.target.value))}
                  className="field !py-1.5 !text-xs"
                />
              </div>
            </div>

            <div>
              <label className="label block mb-1">
                {t(
                  "Telegram Chat ID (Optional · 0%-PII Alerts)",
                  "Telegram Chat ID (Opsional · Notifikasi 0%-PII)"
                )}
              </label>
              <input
                type="text"
                placeholder={t("e.g. 123456789", "contoh: 123456789")}
                value={telegramChatId}
                onChange={(e) => setTelegramChatId(e.target.value)}
                className="field !py-1.5 !text-xs"
              />
            </div>
          </div>
        </div>

        <div className="space-y-2">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={saving}
              onClick={() => handleSaveWatchdog(false)}
              className="btn btn-primary flex-1"
            >
              <Bell size={13} />{" "}
              {saving
                ? t("Sealing...", "Menyimpan...")
                : t("Save to tenant.maps", "Simpan ke tenant.maps")}
            </button>
            {telegramChatId.trim() && (
              <button
                type="button"
                disabled={saving}
                onClick={() => handleSaveWatchdog(true)}
                className="btn"
                title={t("Save & send test ping to Telegram", "Simpan & kirim test ping ke Telegram")}
              >
                <Send size={13} /> {t("Ping Bot", "Ping Bot")}
              </button>
            )}
          </div>
          {statusMsg && <p className="mono text-[11px] text-ok break-words">{statusMsg}</p>}
        </div>
      </div>

      {/* Right: Anonymized Viral Share Card (0% PII) */}
      <div className="lg:col-span-3 panel p-4 flex flex-col justify-between gap-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <span className="label inline-flex items-center gap-1.5">
            <Share2 size={12} className="text-info" /> Anonymized Proof-of-Defense Card (0% PII)
          </span>
          <span className="mono text-[10.5px] text-dim">
            {t(
              "Zero name · zero email · zero leaked URLs",
              "Tanpa nama · tanpa email · tanpa URL bocoran"
            )}
          </span>
        </div>

        <div className="rounded border border-line-2 overflow-hidden bg-bg">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img
            src={ogImageUrl}
            alt="ZeroTrace Anonymized T3 TEE Audit Card"
            className="w-full h-auto block"
          />
        </div>

        <div className="flex flex-wrap gap-2 pt-1">
          <a
            href={`https://twitter.com/intent/tweet?text=${encodeURIComponent(shareText)}&url=${encodeURIComponent(getShareLandingUrl())}`}
            target="_blank"
            rel="noopener noreferrer"
            onClick={recordShareEvent}
            className="btn btn-primary"
          >
            {t("Share on X (@terminal3io)", "Share ke X (@terminal3io)")}
          </a>

          <a
            href={`https://t.me/share/url?url=${encodeURIComponent(getShareLandingUrl())}&text=${encodeURIComponent(shareText)}`}
            target="_blank"
            rel="noopener noreferrer"
            onClick={recordShareEvent}
            className="btn"
          >
            <Send size={13} /> {t("Share on Telegram", "Share ke Telegram")}
          </a>

          <a
            href={ogImageUrl}
            download={`zerotrace-t3-tee-grade-${evaluation.security_grade}.png`}
            onClick={recordShareEvent}
            className="btn"
          >
            <Download size={13} /> {t("Download PNG", "Unduh PNG")}
          </a>

          <button
            type="button"
            onClick={async () => {
              recordShareEvent();
              await navigator.clipboard.writeText(`${shareText} ${getShareLandingUrl()}`);
              setCopiedShare(true);
              setTimeout(() => setCopiedShare(false), 1600);
            }}
            className="btn"
          >
            {copiedShare ? <Check size={13} /> : <Share2 size={13} />}
            {copiedShare ? t("Link Copied", "Tautan Tersalin") : t("Copy Link", "Salin Link")}
          </button>
        </div>
      </div>
    </div>
  );
}
