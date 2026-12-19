"use client";

import { ExternalLink } from "lucide-react";
import { useLang } from "@/lib/client/i18n";
import type { ScrubbedFinding, Severity } from "@/types/zerotrace";

export const SEV_STYLE: Record<Severity, string> = {
  CRITICAL: "text-crit border-crit/50 bg-crit/10",
  HIGH: "text-warn border-warn/50 bg-warn/10",
  MEDIUM: "text-info border-info/40 bg-info/10",
  LOW: "text-muted border-line-2 bg-panel-2",
};

const VECTOR_LABEL_EN: Record<string, string> = {
  dork_document: "Dork · public document",
  dork_repository: "Dork · repository / CV",
  dork_handle: "Dork · paste / config",
  email_breach: "Breach metadata",
  password_hash: "Password k-anonymity",
  username_footprint: "Username footprint",
  git_commit_email: "Commit email leak",
  domain_surface: "Domain surface",
};

const VECTOR_LABEL_ID: Record<string, string> = {
  dork_document: "Dork · dokumen publik",
  dork_repository: "Dork · repositori / CV",
  dork_handle: "Dork · paste / config",
  email_breach: "Breach metadata",
  password_hash: "Password k-anonymity",
  username_footprint: "Jejak username",
  git_commit_email: "Kebocoran email commit",
  domain_surface: "Permukaan domain",
};

export function FindingCard({ f }: { f: ScrubbedFinding }) {
  const { lang, t } = useLang();
  const vecLabel =
    lang === "id"
      ? (VECTOR_LABEL_ID[f.vector] ?? f.vector)
      : (VECTOR_LABEL_EN[f.vector] ?? f.vector);

  // High-signal PII exposure highlights parsed from live XposedOrNot breach metadata
  const breachAlerts: Array<{ key: string; en: string; id: string; critical: boolean }> = [];
  if (f.vector === "email_breach") {
    const text = `${f.title_redacted} ${f.snippet_redacted}`;
    if (/\b(phone|phones|mobile|sms|whatsapp|telephone|handphone)\b/i.test(text)) {
      breachAlerts.push({
        key: "phone",
        en: "PHONE NUMBER EXPOSED IN BREACH",
        id: "NO. HP BOCOR DI BREACH",
        critical: true,
      });
    }
    if (/\b(password|passwords|plaintext|easytocrack|credentials?)\b/i.test(text)) {
      breachAlerts.push({
        key: "password",
        en: "PASSWORD EXPOSED IN BREACH",
        id: "PASSWORD BOCOR DI BREACH",
        critical: true,
      });
    }
    if (/\b(address|addresses|physical|geographic|birth|dob|national id|passport|nik|ktp|ssn)\b/i.test(text)) {
      breachAlerts.push({
        key: "address_id",
        en: "ADDRESS / ID EXPOSED IN BREACH",
        id: "ALAMAT / DATA DIRI BOCOR",
        critical: false,
      });
    }
  }

  return (
    <article className="panel p-4 flex flex-col gap-2.5 hover:border-line-2 transition-colors">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="mono text-[10.5px] font-semibold px-1.5 py-0.5 rounded border border-line-2 text-text">
          {f.badge}
        </span>
        <span className={`mono text-[10.5px] font-semibold px-1.5 py-0.5 rounded border ${SEV_STYLE[f.severity]}`}>
          {f.severity}
        </span>
        <span className="label">{vecLabel}</span>
        {f.redaction_count > 0 && (
          <span className="ml-auto mono text-[10.5px] text-ok">
            {f.redaction_count} {t("PII scrubbed in TEE", "PII disensor di TEE")}
          </span>
        )}
      </div>

      {breachAlerts.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {breachAlerts.map((a) => (
            <span
              key={a.key}
              className={`mono text-[10px] font-bold tracking-wider px-2 py-0.5 border ${
                a.critical
                  ? "border-crit/60 bg-crit/15 text-crit"
                  : "border-warn/60 bg-warn/15 text-warn"
              }`}
            >
              {lang === "id" ? a.id : a.en}
            </span>
          ))}
        </div>
      )}

      <h3 className="text-sm font-medium text-text leading-snug break-words">{f.title_redacted}</h3>

      <p className="mono text-[12px] leading-relaxed text-muted break-words border-l-2 border-line-2 pl-3">
        {f.snippet_redacted}
      </p>

      <div className="flex items-center justify-between gap-3 pt-1">
        <a
          href={f.source_url}
          target="_blank"
          rel="noopener noreferrer nofollow"
          className="mono text-[11.5px] text-info hover:underline inline-flex items-center gap-1 min-w-0"
        >
          <span className="truncate">{f.source_domain}</span>
          <ExternalLink size={11} className="shrink-0" />
        </a>
        <span className="mono text-[10.5px] text-dim shrink-0">
          {f.source_label}
          {f.published_date ? ` · ${f.published_date}` : ""}
        </span>
      </div>
    </article>
  );
}
