"use client";

import { useEffect, useMemo, useState } from "react";
import { Check, Copy, ExternalLink, FileText, Mail } from "lucide-react";
import { useLang } from "@/lib/client/i18n";
import type { RemediationItem, ScrubbedFinding } from "@/types/zerotrace";
import { SEV_STYLE } from "./FindingCard";

const GOOGLE_LINKS = [
  {
    en: "Google — Remove personal info from Search",
    id: "Google — Hapus info pribadi dari Penelusuran",
    href: "https://support.google.com/websearch/troubleshooter/9685456",
  },
  {
    en: "Google — Results about you (monitor & request removal)",
    id: "Google — Results about you (pantau & minta hapus)",
    href: "https://myactivity.google.com/results-about-you",
  },
  {
    en: "Google — Remove outdated content (after host deletes file)",
    id: "Google — Hapus konten usang (setelah situs menghapus file)",
    href: "https://search.google.com/search-console/remove-outdated-content",
  },
];

function buildLetter(params: {
  name: string;
  email: string;
  urls: string[];
  domain: string;
  lang: "id" | "en";
}) {
  const today = new Date().toISOString().slice(0, 10);
  const list = params.urls.map((u, i) => `  ${i + 1}. ${u}`).join("\n");
  if (params.lang === "en") {
    return `Subject: Data Subject Erasure Request (GDPR Art. 17 / Indonesian PDP Law No. 27 of 2022)

To: Data Protection Officer / Site Administrator — ${params.domain}
Date: ${today}

I, ${params.name || "[Full Name]"}, am the data subject of personal data published at the following URL(s) under your control:

${list}

The material contains my personal data (which may include national ID number, phone number, address and/or email) published without my consent and no longer necessary for its original purpose.

Pursuant to Article 17 GDPR (Right to Erasure) and Articles 8 and 43 of Indonesian Law No. 27 of 2022 on Personal Data Protection, I request that you:
  (a) remove or redact my personal data from the documents above within 3 x 24 hours (or no later than 30 days);
  (b) remove cached copies and mirrors on your servers; and
  (c) request de-indexing from search engines once removed.

Please confirm completion by replying to ${params.email || "[email]"}.

Sincerely,
${params.name || "[Full Name]"}`;
  }
  return `Perihal: Permohonan Penghapusan Data Pribadi (UU No. 27 Tahun 2022 tentang PDP / GDPR Pasal 17)

Kepada Yth. Pejabat Pelindungan Data Pribadi / Administrator Situs — ${params.domain}
Tanggal: ${today}

Saya yang bertanda tangan di bawah ini, ${params.name || "[Nama Lengkap]"}, adalah subjek data pribadi yang dipublikasikan pada tautan berikut di bawah kendali Bapak/Ibu:

${list}

Dokumen tersebut memuat data pribadi saya (dapat berupa NIK, nomor telepon, alamat dan/atau email) yang dipublikasikan tanpa persetujuan dan tidak lagi diperlukan untuk tujuan semula.

Berdasarkan Pasal 8 dan Pasal 43 Undang-Undang Nomor 27 Tahun 2022 tentang Pelindungan Data Pribadi serta Pasal 17 GDPR (Right to Erasure), saya memohon agar:
  (a) data pribadi saya dihapus atau disensor dari dokumen di atas paling lambat 3 x 24 jam;
  (b) salinan cache dan mirror di server Bapak/Ibu turut dihapus; dan
  (c) setelah dihapus, dilakukan permintaan de-indeks ke mesin pencari.

Mohon konfirmasi penyelesaian melalui balasan ke ${params.email || "[email]"}.

Hormat saya,
${params.name || "[Nama Lengkap]"}`;
}

export function RemediationKit({
  remediations,
  findings,
  completed,
  onToggle,
  rawScore,
  identity,
}: {
  remediations: RemediationItem[];
  findings: ScrubbedFinding[];
  completed: Set<string>;
  onToggle: (id: string) => void;
  rawScore: number;
  identity: { name: string; email: string };
}) {
  const { lang: uiLang, t } = useLang();

  const takedownTargets = useMemo(
    () =>
      findings.filter(
        (f) =>
          f.vector === "dork_document" || f.vector === "dork_repository" || f.vector === "dork_handle"
      ),
    [findings]
  );

  const domains = useMemo(
    () => Array.from(new Set(takedownTargets.map((f) => f.source_domain))),
    [takedownTargets]
  );

  const [domain, setDomain] = useState<string>(domains[0] ?? "");
  const [letterLang, setLetterLang] = useState<"id" | "en">(uiLang);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setLetterLang(uiLang);
  }, [uiLang]);

  useEffect(() => {
    if (domains.length > 0 && !domains.includes(domain)) {
      setDomain(domains[0]);
    }
  }, [domains, domain]);

  const urls = takedownTargets.filter((f) => f.source_domain === domain).map((f) => f.source_url);
  const letter = buildLetter({
    name: identity.name,
    email: identity.email,
    urls,
    domain,
    lang: letterLang,
  });

  const credit = remediations
    .filter((r) => completed.has(r.id))
    .reduce((a, r) => a + r.score_reduction, 0);
  const projected = Math.max(0, rawScore - credit);

  return (
    <div className="grid gap-4 lg:grid-cols-5">
      <div className="lg:col-span-2 panel p-4">
        <div className="flex items-center justify-between mb-3">
          <span className="label">{t("Priority Checklist", "Checklist Prioritas")}</span>
          <span className="mono text-xs text-muted">
            {t("projected score", "proyeksi skor")}{" "}
            <span className="text-ok font-semibold">{projected}</span>/100
          </span>
        </div>
        <ul className="space-y-2">
          {remediations.map((r) => {
            const done = completed.has(r.id);
            return (
              <li key={r.id}>
                <button
                  type="button"
                  onClick={() => onToggle(r.id)}
                  className={`w-full text-left flex gap-3 p-2.5 rounded border transition-colors cursor-pointer ${
                    done ? "border-ok/40 bg-ok/5" : "border-line hover:border-line-2"
                  }`}
                >
                  <span
                    className={`mt-0.5 h-4 w-4 shrink-0 rounded-sm border flex items-center justify-center ${
                      done ? "bg-ok border-ok text-black" : "border-line-2"
                    }`}
                  >
                    {done && <Check size={12} strokeWidth={3} />}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className={`block text-[13px] leading-snug ${done ? "text-muted line-through" : "text-text"}`}>
                      {r.title}
                    </span>
                    <span className="mt-1 flex items-center gap-2">
                      <span className={`mono text-[10px] px-1 rounded border ${SEV_STYLE[r.priority]}`}>
                        {r.priority}
                      </span>
                      <span className="mono text-[10.5px] text-dim">
                        −{r.score_reduction} {t("pts", "poin")}
                      </span>
                      {r.target_url && (
                        <a
                          href={r.target_url}
                          target="_blank"
                          rel="noopener noreferrer"
                          onClick={(e) => e.stopPropagation()}
                          className="mono text-[10.5px] text-info hover:underline inline-flex items-center gap-0.5"
                        >
                          {t("open", "buka")} <ExternalLink size={10} />
                        </a>
                      )}
                    </span>
                  </span>
                </button>
              </li>
            );
          })}
        </ul>

        <div className="mt-5">
          <span className="label">{t("Google Search De-Indexing", "De-indeks Google")}</span>
          <ol className="mt-2 space-y-1.5 text-[12.5px] text-muted list-decimal pl-4">
            <li>
              {t(
                "Send formal erasure notice to the site admin (generator on the right).",
                "Kirim surat takedown ke admin situs (generator di samping)."
              )}
            </li>
            <li>
              {t(
                "If it exposes National ID / Phone / Address, file a direct Google PII removal.",
                "Jika berisi NIK/HP/alamat, ajukan penghapusan langsung ke Google."
              )}
            </li>
            <li>
              {t(
                "Once deleted at source, purge Google's cached snippet.",
                "Setelah file dihapus, minta Google membuang cache usang."
              )}
            </li>
          </ol>
          <div className="mt-2 flex flex-col gap-1">
            {GOOGLE_LINKS.map((l) => (
              <a
                key={l.href}
                href={l.href}
                target="_blank"
                rel="noopener noreferrer"
                className="mono text-[11.5px] text-info hover:underline inline-flex items-center gap-1"
              >
                {uiLang === "id" ? l.id : l.en} <ExternalLink size={10} />
              </a>
            ))}
          </div>
        </div>
      </div>

      <div className="lg:col-span-3 panel p-4 flex flex-col">
        <div className="flex flex-wrap items-center gap-2 mb-3">
          <FileText size={14} className="text-ok" />
          <span className="label mr-auto">
            {t(
              "Takedown Notice Generator · GDPR / PDP Law",
              "Generator Surat Takedown · UU PDP / GDPR"
            )}
          </span>
          <select
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            className="field !w-auto !py-1.5 !text-xs"
            disabled={domains.length === 0}
          >
            {domains.length === 0 && (
              <option value="">{t("no document targets", "tidak ada target dokumen")}</option>
            )}
            {domains.map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </select>
          <div className="flex border border-line-2 rounded overflow-hidden">
            {(["en", "id"] as const).map((l) => (
              <button
                key={l}
                type="button"
                onClick={() => setLetterLang(l)}
                className={`mono text-[11px] px-2 py-1 cursor-pointer ${
                  letterLang === l ? "bg-panel-2 text-text font-semibold" : "text-dim"
                }`}
              >
                {l.toUpperCase()}
              </button>
            ))}
          </div>
        </div>

        {domains.length === 0 ? (
          <p className="mono text-xs text-dim py-8 text-center">
            {t(
              "No public document/paste leaks require takedown. Enable Full-Name Dorking (verify self-ownership in T3 TEE) to scan indexed PDFs & spreadsheets.",
              "Tidak ada dokumen publik yang perlu di-takedown. Aktifkan Full-Name Dorking (verifikasi kepemilikan di T3 TEE) untuk memindai dokumen."
            )}
          </p>
        ) : (
          <>
            <textarea
              readOnly
              value={letter}
              className="field flex-1 min-h-[320px] !text-[12px] leading-relaxed resize-y"
            />
            <p className="mono text-[10.5px] text-dim mt-2">
              {t(
                "Assembled locally in your browser — raw name & email are never persisted on ZeroTrace servers.",
                "Surat dirakit di browser Anda — nama & email tidak disimpan di server ZeroTrace."
              )}
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  await navigator.clipboard.writeText(letter);
                  setCopied(true);
                  setTimeout(() => setCopied(false), 1600);
                }}
              >
                {copied ? <Check size={13} /> : <Copy size={13} />}{" "}
                {copied ? t("Copied", "Tersalin") : t("Copy Notice", "Salin")}
              </button>
              <a
                className="btn"
                href={`mailto:?subject=${encodeURIComponent(letter.split("\n")[0].replace(/^(Perihal|Subject): /, ""))}&body=${encodeURIComponent(letter)}`}
              >
                <Mail size={13} /> {t("Open in Email Client", "Buka di Email")}
              </a>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
