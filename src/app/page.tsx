"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  FileWarning,
  Fingerprint,
  GitBranch,
  Lock,
  Pause,
  Play,
  Radar,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { AttackGraph } from "@/components/AttackGraph";
import { ZeroTraceLogo } from "@/components/ZeroTraceLogo";
import { LangSwitcher, useLang } from "@/lib/client/i18n";
import type { GraphEdge, GraphNode, PublicMetricsResponse } from "@/types/zerotrace";

/** Client-side live preview mirror of the WASM enclave scrubber for the homepage interactive sandbox */
function livePreviewScrub(raw: string, subjectName: string) {
  let nikCount = 0;
  let phoneCount = 0;
  let emailCount = 0;
  let secretCount = 0;

  let out = raw;

  // 1. Secrets
  out = out.replace(
    /\b(ghp_|github_pat_|gho_|sk-proj-|sk-live-|sk-|AKIA|AIza|xoxb-|glpat-)([A-Za-z0-9_-]{8,})/g,
    (_m, p: string, r: string) => {
      secretCount += 1;
      return `${p}****...**${r.slice(-2)}`;
    }
  );

  // 2. Emails
  out = out.replace(
    /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g,
    (_m, l: string, d: string) => {
      emailCount += 1;
      return `${l.slice(0, 2)}***@${d}`;
    }
  );

  // 3. Dukcapil NIK 16-digit
  out = out.replace(/(?<![A-Za-z0-9/=_])(\d{16})(?![A-Za-z0-9])/g, (full, digits: string) => {
    const prov = Number(digits.slice(0, 2));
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
    if (!validProv || !validDay || mm < 1 || mm > 12 || seq === 0) return full;
    nikCount += 1;
    return `${digits.slice(0, 4)}-****-****-**${digits.slice(-2)}`;
  });

  // 4. Phones
  out = out.replace(
    /(?<![A-Za-z0-9/=_])(\+?\d[\d\s.-]{8,16}\d)(?![A-Za-z0-9])/g,
    (full) => {
      const hasPlus = full.trim().startsWith("+");
      const digits = full.replace(/\D/g, "");
      const ok =
        (hasPlus && digits.length >= 10 && digits.length <= 15) ||
        (digits.startsWith("08") && digits.length >= 10 && digits.length <= 14) ||
        (digits.startsWith("628") && digits.length >= 11 && digits.length <= 15);
      if (!ok) return full;
      phoneCount += 1;
      const prefix = hasPlus ? `+${digits.slice(0, 4)}` : digits.slice(0, 4);
      return `${prefix}-****-**${digits.slice(-2)}`;
    }
  );

  // LLM-bound tokenized output (0% subject name)
  let llmOut = out;
  if (subjectName.trim().length >= 3) {
    const escaped = subjectName.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    llmOut = llmOut.replace(new RegExp(escaped, "gi"), "[VERIFIED_SUBJECT]");
  }

  return {
    uiRedacted: out,
    llmSanitized: llmOut,
    total: nikCount + phoneCount + emailCount + secretCount,
    nikCount,
    phoneCount,
    emailCount,
    secretCount,
  };
}

/** Scroll-triggered reveal observer hook */
function useScrollReveal() {
  useEffect(() => {
    const els = Array.from(document.querySelectorAll(".zt-reveal"));
    if (!("IntersectionObserver" in window)) {
      els.forEach((el) => el.classList.add("is-visible"));
      return;
    }
    const obs = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            obs.unobserve(entry.target);
          }
        }
      },
      { threshold: 0.12 }
    );
    els.forEach((el) => obs.observe(el));
    return () => obs.disconnect();
  }, []);
}

function ConstellationIcon() {
  return (
    <svg width="28" height="28" viewBox="0 0 28 28" fill="none" aria-hidden="true">
      <line x1="5" y1="5" x2="14" y2="14" stroke="#5c6356" strokeWidth="1" />
      <line x1="23" y1="5" x2="14" y2="14" stroke="#5c6356" strokeWidth="1" />
      <line x1="5" y1="23" x2="14" y2="14" stroke="#5c6356" strokeWidth="1" />
      <line x1="23" y1="23" x2="14" y2="14" stroke="#5c6356" strokeWidth="1" />
      <rect x="3" y="3" width="4" height="4" fill="#c5ff4a" />
      <rect x="21" y="3" width="4" height="4" fill="#c5ff4a" />
      <rect x="12" y="12" width="4" height="4" fill="#ffffff" className="zt-pulse-node" />
      <rect x="3" y="21" width="4" height="4" fill="#c5ff4a" />
      <rect x="21" y="21" width="4" height="4" fill="#3a4233" />
    </svg>
  );
}

/** Animated Shimmering Enclave Silicon Cluster (T3N TEE Hardware Pipeline) */
function AnimatedEnclaveSiliconCluster() {
  const cells: Array<{ c: number; r: number; cutout?: boolean; label?: string }> = [
    { c: 0, r: 0, cutout: true, label: "TEE" },
    { c: 1, r: 0, label: "OTP" },
    { c: 2, r: 0, label: "DORK" },
    { c: 3, r: 0, label: "BREACH" },
    { c: 4, r: 0, label: "GIT" },
    { c: 0, r: 1, label: "DID" },
    { c: 1, r: 1, label: "WASM" },
    { c: 2, r: 1, label: "SCRUB" },
    { c: 3, r: 1, label: "0% PII" },
    { c: 4, r: 1, label: "GRAPH" },
    { c: 5, r: 1, label: "AI" },
    { c: 2, r: 2, label: "MERKLE" },
    { c: 3, r: 2, label: "KV" },
    { c: 2, r: 3, label: "PROOF" },
  ];
  const cellSet = new Set(cells.map((x) => `${x.c},${x.r}`));

  return (
    <div className="relative overflow-hidden p-2">
      {/* Vertical sweeping enclave laser beam */}
      <div className="pointer-events-none absolute inset-x-0 top-0 h-16 bg-gradient-to-b from-transparent via-ok/15 to-transparent zt-vertical-beam" />

      <svg
        viewBox="0 0 540 340"
        className="w-full max-w-[490px] mx-auto h-auto select-none relative z-10"
        aria-hidden="true"
      >
        {cells.map(({ c, r, cutout, label }, idx) => {
          const x = 16 + c * 84;
          const y = 16 + r * 80;
          const hasRight = cellSet.has(`${c + 1},${r}`);
          const hasDown = cellSet.has(`${c},${r + 1}`);
          return (
            <g
              key={`${c}-${r}`}
              className={cutout ? "" : "zt-cell-wave"}
              style={cutout ? undefined : { animationDelay: `${idx * 0.18}s` }}
            >
              {cutout ? (
                <>
                  <rect
                    x={x}
                    y={y}
                    width="60"
                    height="56"
                    fill="#080c05"
                    stroke="#c5ff4a"
                    strokeOpacity="0.85"
                    strokeWidth="1.5"
                  />
                  <circle
                    cx={x + 30}
                    cy={y + 22}
                    r="11"
                    fill="none"
                    stroke="#c5ff4a"
                    strokeWidth="1"
                    className="zt-radar-ping"
                  />
                  <rect x={x + 24} y={y + 16} width="12" height="10" fill="none" stroke="#c5ff4a" strokeWidth="1.4" />
                  <path d={`M${x + 27} ${y + 16} V${y + 12} A3 3 0 0 1 ${x + 33} ${y + 12} V${y + 16}`} fill="none" stroke="#c5ff4a" strokeWidth="1.4" />
                  <text
                    x={x + 30}
                    y={y + 42}
                    textAnchor="middle"
                    fill="#c5ff4a"
                    fontSize="9"
                    fontWeight="700"
                    fontFamily="monospace"
                    letterSpacing="1.2"
                  >
                    {label}
                  </text>
                </>
              ) : (
                <>
                  <rect
                    x={x}
                    y={y}
                    width="60"
                    height="56"
                    fill="#c5ff4a"
                    className="hover:fill-white transition-colors duration-200"
                  />
                  {label && (
                    <text
                      x={x + 30}
                      y={y + 32}
                      textAnchor="middle"
                      fill="#050704"
                      fontSize="9.5"
                      fontWeight="800"
                      fontFamily="monospace"
                      letterSpacing="0.8"
                    >
                      {label}
                    </text>
                  )}
                </>
              )}
              {hasRight && (
                <rect x={x + 60} y={y + 21} width="24" height="14" fill="#c5ff4a" />
              )}
              {hasDown && (
                <rect x={x + 23} y={y + 56} width="14" height="24" fill="#c5ff4a" />
              )}
            </g>
          );
        })}

        {/* Animated data packet trace across the silicon cells */}
        <path
          d="M46 44 H382 V124 H214 V284"
          fill="none"
          stroke="#000000"
          strokeOpacity="0.32"
          strokeWidth="1.8"
          className="zt-dash-flow"
        />
      </svg>
    </div>
  );
}

/** Kinetic Animated Enclave Radar & Flowing Circuit Schematic */
function KineticEnclaveCircuit({ activePulseStep }: { activePulseStep: number }) {
  return (
    <svg
      viewBox="0 0 460 320"
      className="w-full h-auto max-w-[460px] ml-auto select-none"
      aria-hidden="true"
    >
      {/* Outer blueprint framing cells */}
      <rect x="252" y="10" width="194" height="176" fill="rgba(8,11,6,0.7)" stroke="#1d2419" strokeWidth="1" />
      <rect x="44" y="148" width="244" height="158" fill="rgba(8,11,6,0.7)" stroke="#1d2419" strokeWidth="1" />

      {/* Rotating radar ring inside upper enclave cell */}
      <circle
        cx="350"
        cy="102"
        r="54"
        fill="none"
        stroke="rgba(197, 255, 74, 0.18)"
        strokeWidth="1"
        strokeDasharray="8 6"
        className="zt-spin-slow"
      />

      {/* Base static circuit maze */}
      <path
        d="M288 40 H332 A14 14 0 0 1 346 54 V66 H360 V54 A14 14 0 0 1 374 40 H410 A14 14 0 0 1 424 54 V146 A14 14 0 0 1 410 160 H374 A14 14 0 0 1 360 146 V134 H346 V146 A14 14 0 0 1 332 160 H288 A14 14 0 0 1 274 146 V54 A14 14 0 0 1 288 40 Z"
        fill="none"
        stroke="rgba(197, 255, 74, 0.25)"
        strokeWidth="1.25"
      />
      {/* Animated glowing packet stream on upper loop */}
      <path
        d="M288 40 H332 A14 14 0 0 1 346 54 V66 H360 V54 A14 14 0 0 1 374 40 H410 A14 14 0 0 1 424 54 V146 A14 14 0 0 1 410 160 H374 A14 14 0 0 1 360 146 V134 H346 V146 A14 14 0 0 1 332 160 H288 A14 14 0 0 1 274 146 V54 A14 14 0 0 1 288 40 Z"
        fill="none"
        stroke="#c5ff4a"
        strokeWidth="1.6"
        className="zt-dash-flow"
      />

      {/* Lower Zero-PII Scrubber circuit maze */}
      <path
        d="M84 190 A16 16 0 1 1 116 190 V214 H162 V180 H230 V204 H258 A14 14 0 1 1 258 232 H230 V264 A16 16 0 1 1 198 264 V242 H136 V270 A16 16 0 1 1 104 270 V224 H84 A16 16 0 1 1 84 190 Z"
        fill="none"
        stroke="rgba(197, 255, 74, 0.26)"
        strokeWidth="1.25"
      />
      <path
        d="M84 190 A16 16 0 1 1 116 190 V214 H162 V180 H230 V204 H258 A14 14 0 1 1 258 232 H230 V264 A16 16 0 1 1 198 264 V242 H136 V270 A16 16 0 1 1 104 270 V224 H84 A16 16 0 1 1 84 190 Z"
        fill="none"
        stroke="#c5ff4a"
        strokeWidth="1.5"
        className="zt-dash-flow"
      />

      {/* Bridge bus connecting OSINT ingest -> WASM TEE core */}
      <path
        d="M353 160 V218 H272"
        fill="none"
        stroke="#c5ff4a"
        strokeWidth="1.6"
        className="zt-dash-flow"
      />

      {/* Radar ping rings on active nodes */}
      <circle
        cx={activePulseStep % 2 === 0 ? 351 : 196}
        cy={activePulseStep % 2 === 0 ? 102 : 214}
        r="12"
        fill="none"
        stroke="#c5ff4a"
        strokeWidth="1.4"
        className="zt-radar-ping"
      />
      <rect x="192" y="210" width="8" height="8" fill="#c5ff4a" className="zt-pulse-node" />
      <rect x="347" y="98" width="8" height="8" fill="#c5ff4a" className="zt-pulse-node" />

      {/* Technical HUD labels */}
      <text x="266" y="27" fill="#939c8b" fontSize="9" fontFamily="monospace" letterSpacing="1.4">
        T3N ENCLAVE // CONTRACT #1265
      </text>
      <text x="58" y="166" fill="#939c8b" fontSize="9" fontFamily="monospace" letterSpacing="1.4">
        WASM PII REDACTOR (0% EGRESS)
      </text>
      <text x="432" y="25" fill="#c5ff4a" fontSize="11" fontFamily="monospace">
        +
      </text>
      <text x="56" y="296" fill="#c5ff4a" fontSize="11" fontFamily="monospace">
        +
      </text>
    </svg>
  );
}

const SANDBOX_PRESETS = [
  {
    labelEn: "Campus Scholarship PDF Leak",
    labelId: "Bocoran SK Beasiswa PDF Kampus",
    subject: "Rizky Pratama",
    sample:
      "Lampiran SK Beasiswa 2025: Rizky Pratama | NIK: 3273012405990008 | WA: +62812-9988-7766 | Email: rizky.pratama@kampus.ac.id",
  },
  {
    labelEn: "GitHub Commit & .env Token Leak",
    labelId: "Bocoran Git Commit & Token .env",
    subject: "Rizky Pratama",
    sample:
      "Author: Rizky Pratama <rizky.dev@company.io> | DEPLOY_KEY=ghp_998877665544332211abcdefABCDEF9z | Contact: 081388997756",
  },
];

const HERO_LIVE_TRACE = [
  {
    tag: "01/OTP-GATE",
    en: "Verified self-ownership in WASM · raw OTP purged via kv_store::delete",
    id: "Kepemilikan diri valid di WASM · OTP mentah dihapus via kv_store::delete",
  },
  {
    tag: "02/DORK-SCAN",
    en: "Matched public PDF decree & GitHub commit author header (0% scraping)",
    id: "Mendeteksi SK PDF publik & email author Git commit (100% API resmi)",
  },
  {
    tag: "03/WASM-SCRUB",
    en: "Masked NIK 3273-****-****-**08 & WA +6281-****-**66 inside T3 enclave",
    id: "Menyensor NIK 3273-****-****-**08 & WA +6281-****-**66 di dalam enclave T3",
  },
  {
    tag: "04/MERKLE-AI",
    en: "Anchored 32B SHA-256 claims digest · sent 0%-PII tokens to AI Analyst",
    id: "Mencatat digest Merkle SHA-256 · mengirim token 0%-PII ke AI Analyst",
  },
];

const GRAPH_SHOWCASE_PRESETS: Array<{
  titleEn: string;
  titleId: string;
  score: number;
  grade: string;
  defaultSelectedId: string;
  summaryEn: string;
  summaryId: string;
  chainEn: string;
  chainId: string;
  llmPayload: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}> = [
  {
    titleEn: "Case A: Pseudonymous Dev Handle -> Commit Email Doxxing Chain",
    titleId: "Kasus A: Handle Dev Anonim -> Rantai Doxxing Email Commit",
    score: 74,
    grade: "D",
    defaultSelectedId: "exp_commit",
    summaryEn:
      "A pseudonymous developer handle (@zk_builder99) is linked to a private personal email exposed inside an old GitHub commit patch, which correlates directly with a historical credential breach and a public campus PDF.",
    summaryId:
      "Akun developer samaran (@zk_builder99) terhubung ke email pribadi yang bocor di header patch commit GitHub lama, lalu berkorelasi langsung dengan insiden data breach serta SK PDF kampus publik.",
    chainEn:
      "[HANDLE_1] -> leaks_commit_email -> [EMAIL_MASKED_1] -> exposed_in_breach (2023) + indexed_public_document (PDF NIK masked) -> Full Deanonymization & Spear-Phishing Risk.",
    chainId:
      "[HANDLE_1] -> leaks_commit_email -> [EMAIL_MASKED_1] -> exposed_in_breach (2023) + indexed_public_document (SK PDF NIK tersensor) -> Risiko Deanonimisasi & Phishing Tertarget.",
    llmPayload: `SUBJECT_TOKEN: [VERIFIED_SUBJECT]
NODES: [HANDLE_1](MEDIUM), [EMAIL_MASKED_1](HIGH), [COMMIT_HEADER_LEAK](HIGH), [BREACH_CORPUS_2023](CRITICAL), [CAMPUS_PDF_NIK_MASKED](CRITICAL)
RAW_PII_BYTES_SENT: 0`,
    nodes: [
      {
        id: "root",
        label: "Verified Self Identity",
        llm_label: "[VERIFIED_SUBJECT]",
        kind: "identity_root",
        risk_level: "MEDIUM",
      },
      {
        id: "sel_handle",
        label: "@zk_builder99 (Handle)",
        llm_label: "[HANDLE_1]",
        kind: "handle",
        risk_level: "MEDIUM",
      },
      {
        id: "sel_email",
        label: "ri***@kampus.ac.id",
        llm_label: "[EMAIL_MASKED_1]",
        kind: "email",
        risk_level: "HIGH",
      },
      {
        id: "exp_commit",
        label: "GitHub Commit Patch Email",
        llm_label: "[COMMIT_EMAIL_LEAK]",
        kind: "commit_leak",
        risk_level: "HIGH",
      },
      {
        id: "exp_breach",
        label: "Credential Breach (2023)",
        llm_label: "[BREACH_RECORD_1]",
        kind: "breach",
        risk_level: "CRITICAL",
      },
      {
        id: "exp_pdf",
        label: "Campus PDF (NIK 3273-****-**08)",
        llm_label: "[PUBLIC_PDF_PII_MASKED]",
        kind: "document",
        risk_level: "CRITICAL",
      },
      {
        id: "threat_dox",
        label: "Deanonymization & ATO Risk",
        llm_label: "[THREAT_ATO_DOXXING]",
        kind: "threat_outcome",
        risk_level: "CRITICAL",
      },
    ],
    edges: [
      {
        id: "e1",
        source: "root",
        target: "sel_handle",
        relation: "operates_handle",
        risk_weight: 2,
      },
      {
        id: "e2",
        source: "root",
        target: "sel_email",
        relation: "owns_selector",
        risk_weight: 2,
      },
      {
        id: "e3",
        source: "sel_handle",
        target: "exp_commit",
        relation: "leaks_commit_email",
        risk_weight: 4,
      },
      {
        id: "e4",
        source: "exp_commit",
        target: "sel_email",
        relation: "deanonymizes_to_email",
        risk_weight: 5,
      },
      {
        id: "e5",
        source: "sel_email",
        target: "exp_breach",
        relation: "exposed_in_breach",
        risk_weight: 4,
      },
      {
        id: "e6",
        source: "root",
        target: "exp_pdf",
        relation: "indexed_public_document",
        risk_weight: 4,
      },
      {
        id: "e7",
        source: "exp_breach",
        target: "threat_dox",
        relation: "enables_attack_path",
        risk_weight: 5,
      },
      {
        id: "e8",
        source: "exp_pdf",
        target: "threat_dox",
        relation: "enables_attack_path",
        risk_weight: 5,
      },
    ],
  },
  {
    titleEn: "Case B: Public Spreadsheet NIK + Domain DMARC Gap -> Impersonation",
    titleId: "Kasus B: Excel Publik NIK + Celah DMARC Domain -> Penipuan Identitas",
    score: 68,
    grade: "C",
    defaultSelectedId: "b_xlsx",
    summaryEn:
      "An open committee Excel roster exposes a validated 16-digit National ID and WhatsApp number alongside a personal domain lacking a DMARC reject policy, creating a high-confidence KYC fraud and email spoofing path.",
    summaryId:
      "File Excel daftar peserta publik mengekspos NIK 16-digit dan nomor WhatsApp bersamaan dengan domain pribadi yang belum memiliki kebijakan DMARC reject, membuka celah penyalahgunaan identitas dan spoofing email.",
    chainEn:
      "[VERIFIED_SUBJECT] -> indexed_public_document ([XLSX_NIK_PHONE_MASKED]) + exposes_infrastructure ([DMARC_NONE]) -> Targeted Spoofing & Identity Fraud.",
    chainId:
      "[VERIFIED_SUBJECT] -> indexed_public_document ([XLSX_NIK_PHONE_MASKED]) + exposes_infrastructure ([DMARC_NONE]) -> Spoofing Tertarget & Penyalahgunaan Data.",
    llmPayload: `SUBJECT_TOKEN: [VERIFIED_SUBJECT]
NODES: [EMAIL_MASKED_1](MEDIUM), [PUBLIC_XLSX_ROSTER](CRITICAL), [DOMAIN_DMARC_MISSING](HIGH), [CT_DEV_SUBDOMAIN](MEDIUM)
RAW_PII_BYTES_SENT: 0`,
    nodes: [
      {
        id: "b_root",
        label: "Verified Self Identity",
        llm_label: "[VERIFIED_SUBJECT]",
        kind: "identity_root",
        risk_level: "MEDIUM",
      },
      {
        id: "b_email",
        label: "ad***@founder-studio.id",
        llm_label: "[EMAIL_MASKED_1]",
        kind: "email",
        risk_level: "MEDIUM",
      },
      {
        id: "b_xlsx",
        label: "Roster.xlsx (WA +6281-****-**66)",
        llm_label: "[XLSX_NIK_PHONE_MASKED]",
        kind: "document",
        risk_level: "CRITICAL",
      },
      {
        id: "b_dmarc",
        label: "Missing DMARC Reject Policy",
        llm_label: "[DOMAIN_DMARC_GAP]",
        kind: "domain_asset",
        risk_level: "HIGH",
      },
      {
        id: "b_ct",
        label: "staging-api.founder-studio.id",
        llm_label: "[CT_SUBDOMAIN_ASSET]",
        kind: "domain_asset",
        risk_level: "MEDIUM",
      },
      {
        id: "b_threat",
        label: "KYC Fraud & Domain Spoofing",
        llm_label: "[THREAT_SPOOF_KYC]",
        kind: "threat_outcome",
        risk_level: "CRITICAL",
      },
    ],
    edges: [
      {
        id: "be1",
        source: "b_root",
        target: "b_email",
        relation: "owns_selector",
        risk_weight: 2,
      },
      {
        id: "be2",
        source: "b_root",
        target: "b_xlsx",
        relation: "indexed_public_document",
        risk_weight: 5,
      },
      {
        id: "be3",
        source: "b_email",
        target: "b_dmarc",
        relation: "exposes_infrastructure",
        risk_weight: 4,
      },
      {
        id: "be4",
        source: "b_email",
        target: "b_ct",
        relation: "exposes_infrastructure",
        risk_weight: 2,
      },
      {
        id: "be5",
        source: "b_xlsx",
        target: "b_threat",
        relation: "enables_attack_path",
        risk_weight: 5,
      },
      {
        id: "be6",
        source: "b_dmarc",
        target: "b_threat",
        relation: "enables_attack_path",
        risk_weight: 4,
      },
    ],
  },
];

export default function ZeroTraceBlueprintHomePage() {
  const { lang, t } = useLang();
  const [metrics, setMetrics] = useState<PublicMetricsResponse | null>(null);
  const [activeStage, setActiveStage] = useState(0);
  const [activeGraphCase, setActiveGraphCase] = useState(0);
  const [showGraphPayload, setShowGraphPayload] = useState(false);
  const [traceIdx, setTraceIdx] = useState(0);
  const [motionPaused, setMotionPaused] = useState(false);

  // Interactive WASM PII Redaction Playground state
  const [sandboxSubject, setSandboxSubject] = useState(SANDBOX_PRESETS[0].subject);
  const [sandboxInput, setSandboxInput] = useState(SANDBOX_PRESETS[0].sample);

  useScrollReveal();

  useEffect(() => {
    fetch("/api/metrics", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) setMetrics(d as PublicMetricsResponse);
      })
      .catch(() => {});
  }, []);

  // Kinetic live enclave trace ticker in Hero (respects user pause control, R-39)
  useEffect(() => {
    if (motionPaused) return;
    const timer = setInterval(() => {
      setTraceIdx((prev) => (prev + 1) % HERO_LIVE_TRACE.length);
    }, 2800);
    return () => clearInterval(timer);
  }, [motionPaused]);

  const scrubbedPreview = useMemo(
    () => livePreviewScrub(sandboxInput, sandboxSubject),
    [sandboxInput, sandboxSubject]
  );

  const stages = [
    {
      code: "01",
      tag: "SELF-OWNERSHIP GATE",
      titleEn: "ANTI-DOXXING ENCLAVE LOCK",
      titleId: "KUNCI ENCLAVE ANTI-DOXXING",
      descEn:
        "Full-name Google Dorking (filetype:pdf, xlsx, NIK rosters) is dangerous if left open to stalk other people. ZeroTrace locks deep name dorking behind a one-time email verification committed as a salted SHA-256 hash inside z:<tid>:zerotrace_challenges, destroying the raw code immediately upon verification.",
      descId:
        "Google Dorking nama lengkap (filetype:pdf, xlsx, daftar NIK) berbahaya bila disalahgunakan untuk menguntit orang lain. ZeroTrace menguncinya dengan verifikasi OTP email yang disimpan sebagai hash SHA-256 di z:<tid>:zerotrace_challenges, dan langsung memusnahkan kode mentahnya begitu tervalidasi.",
    },
    {
      code: "02",
      tag: "4-VECTOR REAL OSINT",
      titleEn: "LEGAL PUBLIC EXPOSURE SCAN",
      titleId: "PEMINDAIAN OSINT PUBLIK LEGAL",
      descEn:
        "Simultaneously audits 4 real exposure surfaces: (1) Google/Brave document & CV dorks, (2) XposedOrNot email breaches + HIBP 5-char SHA-1 k-anonymity password checks, (3) GitHub commit-email leaks, GitLab, HN, Reddit, npm, Keybase & Gravatar, plus (4) crt.sh subdomains & SPF/DMARC.",
      descId:
        "Memeriksa 4 permukaan bocoran nyata sekaligus: (1) dork dokumen PDF/XLSX & CV, (2) data breach XposedOrNot + password k-anonymity HIBP, (3) bocoran email commit GitHub, GitLab, HN, Reddit, npm, Keybase & Gravatar, serta (4) subdomain crt.sh & DNS SPF/DMARC.",
    },
    {
      code: "03",
      tag: "WASM PII SCRUBBER",
      titleEn: "HARDWARE-ISOLATED REDACTION",
      titleId: "SENSOR PII TERISOLASI HARDWARE",
      descEn:
        "All raw OSINT snippets pass through our Rust wasm32-wasip2 contract (compiled in tenant-base world with zero outbound HTTP permission). Validated 16-digit Indonesian NIKs, phone numbers, emails, and leaked API keys are masked in enclave RAM before returning.",
      descId:
        "Seluruh temuan mentah diproses di kontrak Rust wasm32-wasip2 (world tenant-base tanpa izin HTTP keluar). NIK 16-digit valid Dukcapil, nomor telepon, email, dan API key bocor disensor di memori enclave sebelum dikirim kembali.",
    },
    {
      code: "04",
      tag: "REMEDIATE & DEFEND",
      titleEn: "0%-PII AI & TAKEDOWN KIT",
      titleId: "AI 0%-PII & SURAT TAKEDOWN",
      descEn:
        "The AI Security Analyst receives only tokenized placeholders ([VERIFIED_SUBJECT]) to map your doxxing chain, while you get a 32-byte CCF Merkle receipt, 1-click GDPR / UU PDP takedown letters, Google Search removal links, and SelfOnly encrypted Watchdog monitoring.",
      descId:
        "AI Security Analyst hanya menerima token ([VERIFIED_SUBJECT]) untuk memetakan jalur serangan, lengkap dengan bukti Merkle SHA-256, surat penghapusan resmi UU PDP / GDPR, panduan hapus pencarian Google, dan Watchdog terenkripsi.",
    },
  ];

  return (
    <div
      className={`min-h-screen bg-bg text-text flex flex-col overflow-x-hidden selection:bg-ok selection:text-black ${
        motionPaused ? "zt-motion-paused" : ""
      }`}
    >
      {/* ===================================================================== */}
      {/* 1. TAILORED ZEROTRACE BLUEPRINT TOP NAVIGATION BAR                    */}
      {/* ===================================================================== */}
      <header className="sticky top-0 z-40 bg-black/95 backdrop-blur border-b border-line">
        <div className="w-full sm:w-[95%] xl:w-[90%] max-w-[1600px] mx-auto sm:border-x border-line flex items-stretch justify-between overflow-hidden">
          <Link
            href="/"
            className="px-3.5 sm:px-5 py-2.5 border-r border-line flex items-center shrink-0"
          >
            <ZeroTraceLogo size={30} showWordmark subtitle="SELF-OSINT // T3N TEE" />
          </Link>

          <nav className="hidden xl:flex items-stretch flex-1 min-w-0 mono text-[10px] 2xl:text-[10.5px] tracking-[0.1em] uppercase text-muted whitespace-nowrap">
            <a
              href="#why-tee"
              className="px-3 2xl:px-4 flex items-center border-r border-line hover:text-ok hover:bg-panel transition-colors whitespace-nowrap"
            >
              {t("Why TEE", "Kenapa TEE")}
            </a>
            <a
              href="#how-it-works"
              className="px-3 2xl:px-4 flex items-center border-r border-line hover:text-ok hover:bg-panel transition-colors whitespace-nowrap"
            >
              {t("Pipeline", "Cara Kerja")}
            </a>
            <a
              href="#attack-graph"
              className="px-3 2xl:px-4 flex items-center border-r border-line hover:text-ok hover:bg-panel transition-colors whitespace-nowrap"
            >
              {t("Attack Graph", "Graf Serangan")}
            </a>
            <a
              href="#redactor"
              className="px-3 2xl:px-4 flex items-center border-r border-line hover:text-ok hover:bg-panel transition-colors whitespace-nowrap"
            >
              {t("PII Redactor", "Sensor PII")}
            </a>
            <a
              href="#vectors"
              className="px-3 2xl:px-4 flex items-center border-r border-line hover:text-ok hover:bg-panel transition-colors whitespace-nowrap"
            >
              {t("4 Vectors", "4 Vektor")}
            </a>
            <Link
              href="/metrics"
              className="px-3 2xl:px-4 flex items-center border-r border-line text-ok/90 hover:text-ok hover:bg-panel transition-colors whitespace-nowrap"
            >
              {t("Telemetry", "Telemetri")}
            </Link>
          </nav>

          <div className="flex items-stretch shrink-0">
            <div className="px-2.5 sm:px-3.5 flex items-center border-l border-line">
              <LangSwitcher />
            </div>
            <Link
              href="/console"
              className="px-3.5 sm:px-5 py-3 bg-ok text-black mono text-[10.5px] sm:text-[11px] font-bold tracking-[0.08em] sm:tracking-[0.1em] uppercase flex items-center justify-center gap-1.5 sm:gap-2 hover:bg-[#d7ff78] transition-all whitespace-nowrap"
            >
              <Radar size={14} strokeWidth={2.4} />
              <span className="sm:hidden">{t("Scan", "Cek")}</span>
              <span className="hidden sm:inline">{t("Scan My Footprint", "Cek Jejak Saya")}</span>
            </Link>
          </div>
        </div>

        {/* Mobile / Tablet Quick Section Strip (44px tap targets, R-03) */}
        <nav className="xl:hidden border-t border-line bg-black/95 overflow-x-auto" aria-label="Section navigation">
          <div className="flex items-center mono text-[10.5px] tracking-[0.12em] uppercase text-muted whitespace-nowrap px-2">
            <a href="#why-tee" className="min-h-[44px] px-3 flex items-center hover:text-ok">
              {t("Why T3 TEE", "Kenapa TEE")}
            </a>
            <a href="#how-it-works" className="min-h-[44px] px-3 flex items-center border-l border-line hover:text-ok">
              {t("Pipeline", "Cara Kerja")}
            </a>
            <a href="#attack-graph" className="min-h-[44px] px-3 flex items-center border-l border-line hover:text-ok">
              {t("Attack Graph", "Graf Serangan")}
            </a>
            <a href="#redactor" className="min-h-[44px] px-3 flex items-center border-l border-line hover:text-ok">
              {t("PII Redactor", "Sensor PII")}
            </a>
            <a href="#vectors" className="min-h-[44px] px-3 flex items-center border-l border-line hover:text-ok">
              {t("Vectors", "Vektor")}
            </a>
            <Link href="/metrics" className="min-h-[44px] px-3 flex items-center border-l border-line text-ok">
              {t("Telemetry", "Telemetri")}
            </Link>
          </div>
        </nav>
      </header>

      <main className="flex-1">
        {/* =================================================================== */}
        {/* 2. KINETIC HERO: CLEAR ZEROTRACE VALUE PROPOSITION + LIVE CIRCUIT   */}
        {/* =================================================================== */}
        <section className="w-full sm:w-[95%] xl:w-[90%] max-w-[1600px] mx-auto px-4 sm:px-8 lg:px-12 pt-7 pb-10 sm:pt-10 sm:pb-14 sm:border-x border-b border-line bp-cross relative overflow-hidden">
          <div className="grid lg:grid-cols-12 gap-8 lg:gap-10 items-center">
            {/* Left Staggered Headline & Clear Product Explanation */}
            <div className="lg:col-span-7 min-w-0 space-y-5 sm:space-y-7">
              <h1 className="display-arch text-[32px] sm:text-6xl xl:text-[64px] leading-[1.08] text-white">
                <span className="block">{t("FIND YOUR", "TEMUKAN BOCORAN")}</span>
                <span className="block sm:pl-14 text-white/95">
                  {t("EXPOSED DATA", "DATA PRIBADIMU")}
                </span>
                <span className="block pt-1">
                  {t("BEFORE DOXXERS", "SEBELUM")}
                </span>
                <span className="inline-flex items-center gap-3 sm:ml-10 mt-1.5 px-3 sm:px-3.5 py-0.5 border border-ok/50 bg-panel-2 text-ok">
                  {t("EXPLOIT IT", "DISALAHGUNAKAN")}
                </span>
              </h1>

              <p className="text-[13.5px] sm:text-base text-muted leading-relaxed max-w-2xl">
                {t(
                  "ZeroTrace lets you safely audit your own public Google Dork leaks (campus/government PDFs & spreadsheets exposing National IDs and phone numbers), email breaches, Git commit leaks, and domain risks. Every sensitive digit is automatically redacted inside a Terminal 3 WASM Trusted Execution Environment (TEE) before any AI sees it, while anti-doxxing verification stops strangers from scanning your name.",
                  "ZeroTrace membantu kamu memeriksa kebocoran datamu sendiri di internet, mulai dari dokumen PDF/Excel publik di Google yang memuat NIK & nomor HP, insiden data breach email, bocoran email di GitHub commit, hingga celah domain. Seluruh angka sensitif disensor otomatis di dalam enclave hardware Terminal 3 WASM TEE sebelum dianalisis AI, dan kunci Anti-Doxxing mencegah orang asing memindai namamu."
                )}
              </p>

              {/* Clear Primary & Secondary CTAs tailored to ZeroTrace */}
              <div className="flex flex-col sm:flex-row sm:flex-wrap items-stretch sm:items-center gap-3 pt-1">
                <Link href="/console" className="btn btn-primary min-h-[44px] w-full sm:w-auto justify-center !px-6 !py-3.5 !text-xs">
                  <Fingerprint size={15} aria-hidden="true" />
                  {t("Start My Private Self-Audit", "Mulai Audit Identitas Saya")}
                  <ArrowRight size={14} aria-hidden="true" />
                </Link>
                <a href="#attack-graph" className="btn min-h-[44px] w-full sm:w-auto justify-center !px-5 !py-3.5 !text-xs">
                  {t("Inspect Attack-Path Graph", "Inspeksi Graf Serangan")}
                </a>
              </div>

              {/* 3 Micro Proof Pillars */}
              <div className="grid sm:grid-cols-3 gap-4 pt-5 border-t border-line mono text-[11px]">
                <div className="flex items-start gap-2">
                  <Lock size={14} className="text-ok shrink-0 mt-0.5" />
                  <span className="text-muted">
                    <strong className="text-white block">Anti-Doxxing Locked</strong>
                    {t("Blocks 3rd-party stalking", "Blokir dorking nama orang lain")}
                  </span>
                </div>
                <div className="flex items-start gap-2">
                  <ShieldCheck size={14} className="text-ok shrink-0 mt-0.5" />
                  <span className="text-muted">
                    <strong className="text-white block">0% Raw PII to AI</strong>
                    {t("Scrubbed in Rust WASM TEE", "Disensor di Rust WASM TEE")}
                  </span>
                </div>
                <div className="flex items-start gap-2">
                  <FileWarning size={14} className="text-ok shrink-0 mt-0.5" />
                  <span className="text-muted">
                    <strong className="text-white block">1-Click Takedown</strong>
                    {t("GDPR & UU PDP erasure kit", "Surat hapus UU PDP & GDPR")}
                  </span>
                </div>
              </div>
            </div>

            {/* Right Kinetic Enclave Circuit + Live Animated Execution Feed */}
            <div className="lg:col-span-5 min-w-0 flex flex-col justify-between gap-4">
              <div className="hidden sm:block">
                <KineticEnclaveCircuit activePulseStep={traceIdx} />
              </div>

              {/* Live Cycling Enclave Stream Box */}
              <div className="w-full lg:ml-auto lg:max-w-[400px] border border-line-2 bg-panel bp-cross">
                <div className="px-4 py-2 border-b border-line flex items-center justify-between gap-2 mono text-[10px] uppercase tracking-widest">
                  <span className="text-muted">T3N ENCLAVE STREAM · #1265</span>
                  <button
                    type="button"
                    onClick={() => setMotionPaused((p) => !p)}
                    aria-pressed={motionPaused}
                    aria-label={
                      motionPaused
                        ? t("Resume live enclave motion", "Lanjutkan animasi enclave")
                        : t("Pause live enclave motion", "Jeda animasi enclave")
                    }
                    className="inline-flex items-center gap-1 px-2 py-1 border border-line-2 text-ok hover:border-ok transition-colors"
                  >
                    {motionPaused ? <Play size={11} aria-hidden="true" /> : <Pause size={11} aria-hidden="true" />}
                    <span>{motionPaused ? t("Resume", "Lanjut") : t("Pause", "Jeda")}</span>
                  </button>
                </div>

                <div className="p-4 space-y-2 mono text-[11px]">
                  {HERO_LIVE_TRACE.map((row, idx) => {
                    const isCurrent = traceIdx === idx;
                    return (
                      <div
                        key={row.tag}
                        className={`p-2 border transition-all duration-300 ${
                          isCurrent
                            ? "border-ok/60 bg-ok/10 text-white translate-x-1"
                            : "border-transparent text-dim"
                        }`}
                      >
                        <div className="flex items-center justify-between text-[10px]">
                          <span className={isCurrent ? "text-ok font-bold" : "text-dim"}>
                            [{row.tag}]
                          </span>
                          {isCurrent && <span className="text-ok">● ACTIVE</span>}
                        </div>
                        <div className="mt-0.5 leading-snug">
                          {lang === "id" ? row.id : row.en}
                        </div>
                      </div>
                    );
                  })}
                </div>

                <Link
                  href="/console"
                  className="w-full min-h-[44px] px-4 py-2.5 bg-ok text-black mono text-[11px] font-bold tracking-[0.12em] uppercase flex items-center justify-center hover:bg-[#d7ff78] transition-colors"
                >
                  <span>
                    {t("OPEN SELF-OSINT SCANNER CONSOLE", "BUKA KONSOL PEMINDAI SELF-OSINT")}
                  </span>
                </Link>
              </div>
            </div>
          </div>
        </section>

        {/* =================================================================== */}
        {/* 3. WHY TERMINAL 3 TEE? (Woven Animated Silicon + Clear Comparison)  */}
        {/* =================================================================== */}
        <section
          id="why-tee"
          className="zt-reveal w-full sm:w-[95%] xl:w-[90%] max-w-[1600px] mx-auto px-4 sm:px-8 lg:px-12 py-12 sm:py-16 sm:border-x border-b border-line bp-cross"
        >
          <div className="grid lg:grid-cols-12 gap-8 lg:gap-10 items-center">
            <div className="lg:col-span-6 min-w-0">
              <AnimatedEnclaveSiliconCluster />
            </div>

            <div className="lg:col-span-6 min-w-0 space-y-5 sm:space-y-6">
              <span className="label text-ok">
                {t(
                  "WHY CONFIDENTIAL COMPUTING IS MANDATORY FOR SELF-OSINT",
                  "MENGAPA SELF-OSINT WAJIB MEMAKAI TERMINAL 3 TEE"
                )}
              </span>

              <h2 className="display-arch text-3xl sm:text-5xl leading-[1.08] text-white">
                {t("CONVENTIONAL OSINT", "WEB OSINT BIASA")}{" "}
                <span className="text-crit">{t("COLLECTS YOUR PII.", "MENYIMPAN DATAMU.")}</span>
                <span className="block text-ok mt-1">
                  {t("ZEROTRACE BLINDS IT.", "ZEROTRACE MENYENSORNYA.")}
                </span>
              </h2>

              <div className="grid sm:grid-cols-2 gap-3 pt-2">
                <div className="p-4 border border-crit/30 bg-crit/5 space-y-2">
                  <div className="mono text-[10.5px] font-bold text-crit uppercase flex items-center gap-1.5">
                    <ShieldAlert size={13} />
                    {t("Ordinary OSINT Websites", "Website OSINT Biasa")}
                  </div>
                  <ul className="mono text-[11px] text-muted space-y-1.5 leading-relaxed">
                    <li>
                      ✕ {t("Anyone can dork & stalk strangers' full names", "Bebas dipakai doxxing nama orang lain")}
                    </li>
                    <li>
                      ✕ {t("Stores your Name + Email + Handle graph in DB", "Menyimpan peta identitasmu di database mereka")}
                    </li>
                    <li>
                      ✕ {t("Sends raw NIK & phone numbers to third-party LLMs", "Mengirim NIK & No. HP mentah ke server AI luar")}
                    </li>
                  </ul>
                </div>

                <div className="p-4 border border-ok/45 bg-ok/5 space-y-2">
                  <div className="mono text-[10.5px] font-bold text-ok uppercase flex items-center gap-1.5">
                    <CheckCircle2 size={13} />
                    {t("ZeroTrace on Terminal 3 TEE", "ZeroTrace di Terminal 3 TEE")}
                  </div>
                  <ul className="mono text-[11px] text-text space-y-1.5 leading-relaxed">
                    <li>
                      ✓ {t("Enclave OTP proof locks dorking to self-owners", "Wajib bukti kepemilikan di TEE (Anti-Doxxing)")}
                    </li>
                    <li>
                      ✓ {t("Isolated in z:<tid>:zerotrace_* private maps", "Terisolasi terenkripsi di z:<tid>:zerotrace_*")}
                    </li>
                    <li>
                      ✓ {t("Rust WASM scrubs PII before AI analysis", "Rust WASM menyensor PII sebelum menyentuh AI")}
                    </li>
                  </ul>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* =================================================================== */}
        {/* 4. REAL-TIME ENCLAVE TELEMETRY (4-Cell Ruler-Tick Blueprint Grid)   */}
        {/* =================================================================== */}
        <section className="zt-reveal w-full sm:w-[95%] xl:w-[90%] max-w-[1600px] mx-auto sm:border-x border-b border-line bp-cross">
          <div className="grid lg:grid-cols-12">
            <div className="lg:col-span-2 p-5 sm:p-6 border-b lg:border-b-0 lg:border-r border-line flex flex-col justify-between">
              <div>
                <span className="label text-ok">
                  {t("ENCLAVE TELEMETRY", "TELEMETRI ENCLAVE")}
                </span>
                <p className="mono text-[10.5px] text-dim mt-2 leading-relaxed">
                  {t(
                    "0%-PII aggregate counters verified on Terminal 3 Testnet.",
                    "Counter agregat 0%-PII terverifikasi di Terminal 3 Testnet."
                  )}
                </p>
              </div>
              <Link
                href="/metrics"
                className="mono text-[10.5px] text-ok hover:underline uppercase tracking-wider mt-4 inline-flex items-center gap-1"
              >
                {t("Open /metrics", "Buka /metrics")}
              </Link>
            </div>

            <div className="lg:col-span-10 grid sm:grid-cols-2">
              {[
                {
                  label: t("UNIQUE T3 DIDs PROTECTED", "IDENTITAS T3 DID TERLINDUNGI"),
                  value: metrics ? String(metrics.metrics.unique_dids_audited) : "LIVE",
                  sub: "did:t3n:<40-hex>",
                },
                {
                  label: t("WASM32-WASIP2 ENCLAVE EXECUTIONS", "EKSEKUSI KONTRAK WASM TEE"),
                  value: metrics ? String(metrics.metrics.total_wasm_executions) : "1+",
                  sub: metrics
                    ? `CCF ledger seq #${metrics.metrics.last_execution_seq_no || 438937}`
                    : "CCF ledger seq #438937",
                },
                {
                  label: t("SENSITIVE PII TOKENS REDACTED", "TOKEN PII SENSITIF DISENSOR"),
                  value: metrics ? String(metrics.metrics.total_pii_tokens_scrubbed) : "0 LEAKED",
                  sub: t("NIK · Phone · Email · API Keys", "NIK · No. HP · Email · API Key"),
                },
                {
                  label: t("DEPLOYED T3N TEE CONTRACT", "KONTRAK TEE AKTIF DI T3N"),
                  value: "#1265",
                  sub: metrics?.t3_credit_telemetry
                    ? `${Number(metrics.t3_credit_telemetry.available_tokens).toLocaleString()} T3 CREDITS ACTIVE`
                    : "z:<tid>:zerotrace-enclave@0.1.2",
                },
              ].map((cell, i) => (
                <div
                  key={cell.label}
                  className={`p-5 sm:p-8 ruler-ticks pl-7 sm:pl-8 flex flex-col justify-between min-h-[138px] sm:min-h-[162px] border-line hover:bg-panel-2/60 transition-colors ${
                    i % 2 === 0 ? "sm:border-r" : ""
                  } ${i < 3 ? "border-b" : ""} ${i >= 2 ? "sm:border-b-0" : ""}`}
                >
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <span className="label">{cell.label}</span>
                    <span className="mono text-[10px] text-dim">{cell.sub}</span>
                  </div>
                  <div className="display-arch text-4xl sm:text-6xl text-right text-white tracking-tight pt-4 sm:pt-5">
                    {cell.value}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* =================================================================== */}
        {/* 5. HOW IT WORKS + INTERACTIVE LIVE PII REDACTOR PLAYGROUND          */}
        {/* =================================================================== */}
        <section
          id="how-it-works"
          className="zt-reveal w-full sm:w-[95%] xl:w-[90%] max-w-[1600px] mx-auto sm:border-x border-b border-line bp-cross"
        >
          <div className="px-4 sm:px-6 py-3 border-b border-line flex flex-wrap items-center justify-between gap-2">
            <span className="label text-ok">
              {t(
                "4-STAGE CONFIDENTIAL AUDIT PIPELINE",
                "4 TAHAP PIPELINE AUDIT RAHASIA"
              )}
            </span>
            <span className="mono text-[10px] text-dim uppercase tracking-widest">
              {t("SELECT EACH STAGE TO INSPECT", "KLIK TIAP TAHAP UNTUK MELIHAT DETAIL")}
            </span>
          </div>

          <div className="grid lg:grid-cols-12">
            <div className="lg:col-span-7 min-w-0 p-5 sm:p-8 border-b lg:border-b-0 lg:border-r border-dashed border-line-2 flex flex-col justify-between gap-6">
              <div className="flex flex-wrap gap-2">
                {stages.map((st, idx) => (
                  <button
                    key={st.code}
                    type="button"
                    onClick={() => setActiveStage(idx)}
                    className={`mono text-[11px] px-3 py-1.5 border uppercase tracking-wider cursor-pointer transition-all ${
                      activeStage === idx
                        ? "bg-ok text-black border-ok font-bold shadow-[0_0_18px_-4px_rgba(197,255,74,0.5)]"
                        : "border-line-2 bg-panel text-muted hover:text-text hover:border-ok/40"
                    }`}
                  >
                    {st.code} · {st.tag}
                  </button>
                ))}
              </div>

              <div className="space-y-3.5 my-1">
                <div className="inline-block px-2 py-0.5 bg-ok text-black mono text-[10px] font-bold tracking-widest">
                  STEP {stages[activeStage].code} // {stages[activeStage].tag}
                </div>
                <h3 className="display-arch text-3xl sm:text-4xl text-white">
                  {lang === "id" ? stages[activeStage].titleId : stages[activeStage].titleEn}
                </h3>
                <p className="text-sm text-muted leading-relaxed max-w-2xl">
                  {lang === "id" ? stages[activeStage].descId : stages[activeStage].descEn}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-3 pt-2">
                <Link href="/console" className="btn btn-primary">
                  <Radar size={13} />{" "}
                  {t("Run This Pipeline on My Identity", "Jalankan Audit Ini Sekarang")}
                </Link>
                <span className="mono text-[10.5px] text-dim">
                  host:tenant@2.0.0 + host:interfaces@2.4.0
                </span>
              </div>
            </div>

            {/* Interactive Clickable 4-Node Enclave Diagram (Keyboard accessible, R-32/R-39) */}
            <div className="lg:col-span-5 min-w-0 p-5 sm:p-8 flex flex-col items-center justify-center bg-panel/60">
              <svg
                viewBox="0 0 280 220"
                className="w-full max-w-[280px] h-auto"
                role="group"
                aria-label="4-stage confidential enclave pipeline selector"
              >
                <line x1="114" y1="62" x2="166" y2="62" stroke="#c5ff4a" strokeWidth="2" className="zt-dash-flow" />
                <line x1="196" y1="90" x2="84" y2="128" stroke="#c5ff4a" strokeWidth="1.6" className="zt-dash-flow" />
                <line x1="114" y1="156" x2="166" y2="156" stroke="#c5ff4a" strokeWidth="2" className="zt-dash-flow" />

                {[
                  { x: 46, y: 34, idx: 0, label: "01.OTP" },
                  { x: 166, y: 34, idx: 1, label: "02.OSINT" },
                  { x: 46, y: 128, idx: 2, label: "03.WASM" },
                  { x: 166, y: 128, idx: 3, label: "04.KIT" },
                ].map((q) => {
                  const active = activeStage === q.idx;
                  return (
                    <g
                      key={q.label}
                      role="button"
                      tabIndex={0}
                      aria-pressed={active}
                      aria-label={`Select pipeline stage ${q.label}`}
                      onClick={() => setActiveStage(q.idx)}
                      onKeyDown={(ev) => {
                        if (ev.key === "Enter" || ev.key === " ") {
                          ev.preventDefault();
                          setActiveStage(q.idx);
                        }
                      }}
                      className="cursor-pointer"
                    >
                      <rect
                        x={q.x}
                        y={q.y}
                        width="68"
                        height="56"
                        fill={active ? "#c5ff4a" : "#0b0f09"}
                        stroke={active ? "#c5ff4a" : "#283022"}
                        strokeWidth="1.5"
                      />
                      <text
                        x={q.x + 34}
                        y={q.y + 32}
                        textAnchor="middle"
                        fill={active ? "#000000" : "#9ea895"}
                        fontSize="10"
                        fontWeight="700"
                        fontFamily="monospace"
                      >
                        {q.label}
                      </text>
                    </g>
                  );
                })}
                <circle cx="140" cy="109" r="5" fill="#c5ff4a" className="zt-pulse-node" />
              </svg>
              <div className="w-full mt-4 pt-3 border-t border-line flex items-center justify-between mono text-[10px] text-dim">
                <span>WASM OUTBOUND HTTP: DISABLED</span>
                <span className="text-ok">RAW PII LEAK: 0 BYTES</span>
              </div>
            </div>
          </div>

          {/* LIVE INTERACTIVE PII REDACTOR PLAYGROUND */}
          <div id="redactor" className="border-t border-line bg-panel p-6 sm:p-8 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck size={15} className="text-ok" aria-hidden="true" />
                <span className="mono text-xs font-bold uppercase tracking-wider text-text">
                  {t(
                    "Live Enclave PII Redactor Simulator: Try Typing Any NIK, Phone, Email or API Key",
                    "Simulator Sensor PII Enclave: Coba Ketik NIK, No. HP, Email, atau API Key"
                  )}
                </span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {SANDBOX_PRESETS.map((p, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => {
                      setSandboxSubject(p.subject);
                      setSandboxInput(p.sample);
                    }}
                    className="min-h-[44px] sm:min-h-[32px] mono text-[10.5px] px-3 py-1.5 border border-line-2 bg-bg text-muted hover:border-ok hover:text-ok cursor-pointer transition-colors"
                  >
                    {lang === "id" ? p.labelId : p.labelEn}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid lg:grid-cols-12 gap-4">
              <div className="lg:col-span-5 min-w-0 space-y-2.5">
                <div>
                  <label htmlFor="zt-sandbox-subject" className="label block mb-1">
                    {t("Your Verified Name (Replaced Before Reaching AI)", "Nama Terverifikasi (Disamarkan Sebelum Masuk AI)")}
                  </label>
                  <input
                    id="zt-sandbox-subject"
                    type="text"
                    value={sandboxSubject}
                    onChange={(e) => setSandboxSubject(e.target.value)}
                    className="field !py-1.5"
                  />
                </div>
                <div>
                  <label htmlFor="zt-sandbox-snippet" className="label block mb-1">
                    {t(
                      "Raw Leaked Document / Commit Snippet Found on the Web",
                      "Cuplikan Dokumen / Commit Bocor yang Ditemukan di Internet"
                    )}
                  </label>
                  <textarea
                    id="zt-sandbox-snippet"
                    rows={3}
                    value={sandboxInput}
                    onChange={(e) => setSandboxInput(e.target.value)}
                    className="field leading-relaxed"
                  />
                </div>
              </div>

              <div className="lg:col-span-7 min-w-0 grid sm:grid-cols-2 gap-3">
                <div className="zt-card p-4 flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <span className="label text-text">
                        {t("1. Redacted Finding Shown to You", "1. Kartu Temuan Teredaksi untukmu")}
                      </span>
                      <span className="mono text-[10px] text-ok font-bold">
                        {scrubbedPreview.total} PII MASKED
                      </span>
                    </div>
                    <p className="mono text-xs text-muted leading-relaxed break-words">
                      {scrubbedPreview.uiRedacted}
                    </p>
                  </div>
                  <div className="mono text-[10px] text-dim pt-3 border-t border-line mt-3">
                    NIK:{scrubbedPreview.nikCount} · PHONE:{scrubbedPreview.phoneCount} · EMAIL:{scrubbedPreview.emailCount} · SECRET:{scrubbedPreview.secretCount}
                  </div>
                </div>

                <div className="zt-card p-4 !border-ok/40 flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <span className="label text-ok">
                        {t("2. 0%-PII Token Brief Sent to AI", "2. Payload 0%-PII yang Dikirim ke AI")}
                      </span>
                      <ShieldCheck size={13} className="text-ok" />
                    </div>
                    <p className="mono text-xs text-ok/90 leading-relaxed break-words">
                      {scrubbedPreview.llmSanitized}
                    </p>
                  </div>
                  <div className="mono text-[10px] text-dim pt-3 border-t border-line mt-3">
                    {t(
                      "AI analyzes your risk without ever seeing your real name or numbers",
                      "AI menganalisis risikomu tanpa pernah melihat nama atau nomor aslimu"
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* =================================================================== */}
        {/* 5B. INTERACTIVE ZERO-EXPOSURE IDENTITY & ATTACK-PATH GRAPH          */}
        {/* =================================================================== */}
        <section
          id="attack-graph"
          className="zt-reveal w-full sm:w-[95%] xl:w-[90%] max-w-[1600px] mx-auto sm:border-x border-b border-line bp-cross"
        >
          <div className="px-4 sm:px-6 py-3.5 border-b border-line flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div className="flex items-center gap-2">
              <GitBranch size={15} className="text-ok shrink-0" />
              <span className="label text-ok">
                {t(
                  "INTERACTIVE ZERO-EXPOSURE IDENTITY & ATTACK-PATH GRAPH",
                  "GRAF IDENTITAS ZERO-EXPOSURE & JALUR SERANGAN INTERAKTIF"
                )}
              </span>
            </div>

            <div className="flex flex-col sm:flex-row sm:flex-wrap gap-1.5">
              {GRAPH_SHOWCASE_PRESETS.map((preset, idx) => (
                <button
                  key={idx}
                  type="button"
                  onClick={() => setActiveGraphCase(idx)}
                  className={`mono text-[10px] sm:text-[10.5px] px-2.5 sm:px-3 py-1.5 sm:py-1 border uppercase tracking-wider text-left cursor-pointer transition-all ${
                    activeGraphCase === idx
                      ? "bg-ok text-black border-ok font-bold"
                      : "border-line-2 bg-panel text-muted hover:text-white hover:border-ok/40"
                  }`}
                >
                  {lang === "id" ? preset.titleId : preset.titleEn}
                </button>
              ))}
            </div>
          </div>

          <div className="grid lg:grid-cols-12">
            {/* Left Interactive Node & Edge Graph */}
            <div className="lg:col-span-7 min-w-0 p-4 sm:p-8 border-b lg:border-b-0 lg:border-r border-line bg-panel/40 flex flex-col justify-between gap-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="display-arch text-xl sm:text-3xl text-white">
                  {t(
                    "SEE HOW DOXXERS LINK YOUR FOOTPRINT",
                    "LIHAT BAGAIMANA BOCORANMU SALING TERHUBUNG"
                  )}
                </h2>
                <span className="mono text-[10.5px] text-ok">
                  {t(
                    "Click any node to inspect WASM token & edges",
                    "Klik node untuk cek token WASM & relasi"
                  )}
                </span>
              </div>

              <div className="sm:hidden mono text-[10px] text-dim uppercase tracking-wider">
                ← {t("Swipe graph horizontally to explore nodes", "Geser graf ke samping untuk melihat semua node")} →
              </div>

              <AttackGraph
                nodes={GRAPH_SHOWCASE_PRESETS[activeGraphCase].nodes}
                edges={GRAPH_SHOWCASE_PRESETS[activeGraphCase].edges}
                defaultSelectedId={GRAPH_SHOWCASE_PRESETS[activeGraphCase].defaultSelectedId}
              />
            </div>

            {/* Right 0%-PII AI Security Analyst Preview */}
            <div className="lg:col-span-5 min-w-0 p-4 sm:p-8 flex flex-col justify-between gap-5 bg-panel/70">
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="label inline-flex items-center gap-1.5 text-ok">
                    <Activity size={13} className="text-ok" />{" "}
                    {t("AI SECURITY ANALYST (0% RAW PII)", "ANALISIS AI SECURITY (0% PII MENTAH)")}
                  </span>
                  <span className="mono text-[10.5px] px-2 py-0.5 border border-crit/50 text-crit font-bold">
                    SCORE {GRAPH_SHOWCASE_PRESETS[activeGraphCase].score}/100 · GRADE{" "}
                    {GRAPH_SHOWCASE_PRESETS[activeGraphCase].grade}
                  </span>
                </div>

                <p className="text-sm text-text leading-relaxed">
                  {lang === "id"
                    ? GRAPH_SHOWCASE_PRESETS[activeGraphCase].summaryId
                    : GRAPH_SHOWCASE_PRESETS[activeGraphCase].summaryEn}
                </p>

                <div className="p-3.5 border border-line-2 bg-black space-y-1.5">
                  <div className="mono text-[10px] text-warn font-bold tracking-wider uppercase">
                    {t("SANITIZED ATTACK-CHAIN SYNTHESIS", "SINTESIS JALUR SERANGAN TERSANITASI")}
                  </div>
                  <p className="mono text-xs text-muted leading-relaxed">
                    {lang === "id"
                      ? GRAPH_SHOWCASE_PRESETS[activeGraphCase].chainId
                      : GRAPH_SHOWCASE_PRESETS[activeGraphCase].chainEn}
                  </p>
                </div>

                <div>
                  <button
                    type="button"
                    onClick={() => setShowGraphPayload((v) => !v)}
                    className="mono text-[11px] text-ok hover:underline cursor-pointer"
                  >
                    {showGraphPayload
                      ? t("Hide WASM-Sanitized AI Prompt", "Sembunyikan Payload WASM ke AI")
                      : t("Inspect 0%-PII Payload Sent to AI", "Lihat Payload 0%-PII yang Dikirim ke AI")}
                  </button>
                  {showGraphPayload && (
                    <pre className="mt-2 p-3 bg-black border border-line-2 mono text-[10.5px] text-ok/90 overflow-x-auto whitespace-pre-wrap">
                      {GRAPH_SHOWCASE_PRESETS[activeGraphCase].llmPayload}
                    </pre>
                  )}
                </div>
              </div>

              <div className="pt-3 border-t border-line flex flex-wrap items-center justify-between gap-3">
                <span className="mono text-[10.5px] text-dim">
                  z:&lt;tid&gt;:zerotrace-enclave@0.1.2
                </span>
                <Link href="/console" className="btn btn-primary !py-2 !px-4 !text-[11px]">
                  <Radar size={13} />
                  {t("Build My Own Live Graph", "Bangun Graf Identitas Saya")}
                </Link>
              </div>
            </div>
          </div>
        </section>

        {/* =================================================================== */}
        {/* 6. ACID-LIME TICKER + 5 CONCRETE OUTPUTS OVERVIEW                   */}
        {/* =================================================================== */}
        <section className="zt-reveal w-full sm:w-[95%] xl:w-[90%] max-w-[1600px] mx-auto sm:border-x border-b border-line overflow-hidden">
          <div className="bg-ok text-black py-2.5 overflow-hidden border-b border-line">
            <div className="marquee-track mono text-xs sm:text-sm font-bold tracking-[0.2em] uppercase">
              <span>
                · DEFENSIVE GOOGLE DORKING · XPOSEDORNOT BREACH AUDIT · HIBP K-ANONYMITY · GIT COMMIT DOXXING GRAPH · GDPR &amp; UU PDP TAKEDOWN GENERATOR · T3N ENCRYPTED WATCHDOG{" "}
              </span>
              <span>
                · DEFENSIVE GOOGLE DORKING · XPOSEDORNOT BREACH AUDIT · HIBP K-ANONYMITY · GIT COMMIT DOXXING GRAPH · GDPR &amp; UU PDP TAKEDOWN GENERATOR · T3N ENCRYPTED WATCHDOG{" "}
              </span>
            </div>
          </div>

          {/* Tiered Output Hierarchy (2 flagship outputs + 2 supporting defense rows, R-14) */}
          <div className="grid lg:grid-cols-12">
            <div className="lg:col-span-7 p-6 sm:p-8 border-b lg:border-b-0 lg:border-r border-line bg-panel/50 flex flex-col justify-between gap-6">
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-2 mono text-[10.5px] text-ok tracking-widest uppercase">
                    <Fingerprint size={14} aria-hidden="true" /> OUTPUT 01 · PRIMARY ATTESTATION
                  </span>
                  <span className="mono text-[10px] text-dim">CCF MERKLE PROOF</span>
                </div>
                <h3 className="display-arch text-2xl sm:text-3xl text-white">
                  {t("EXPOSURE SCORE & T3N ENCLAVE RECEIPT", "SKOR EKSPOSUR & BUKTI ENCLAVE T3N")}
                </h3>
                <p className="text-sm text-muted leading-relaxed max-w-xl">
                  {t(
                    "0 to 100 risk breakdown across 4 live OSINT vectors, backed by a verifiable Terminal 3 ledger seq_no and 32-byte SHA-256 Merkle claims digest anchored via kv_store::set_claims_digest.",
                    "Skor risiko 0 sampai 100 dari 4 vektor OSINT nyata, dilengkapi nomor urut ledger Terminal 3 dan bukti digest Merkle SHA-256 32-byte."
                  )}
                </p>
              </div>
              <div className="pt-4 border-t border-line flex flex-wrap items-center justify-between gap-3 mono text-[11px]">
                <span className="text-ok">OUTPUT 02 · DOXXING ATTACK-PATH GRAPH</span>
                <span className="text-muted">
                  {t("Multi-hop handle -> commit -> breach -> PDF correlation", "Korelasi lintas handle -> commit -> breach -> PDF")}
                </span>
              </div>
            </div>

            <div className="lg:col-span-5 divide-y divide-line">
              <div className="p-6 space-y-2 hover:bg-panel-2/60 transition-colors">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-2 mono text-[10px] text-ok tracking-widest uppercase">
                    <FileWarning size={13} aria-hidden="true" /> OUTPUT 03
                  </span>
                  <span className="mono text-[10px] text-dim">GDPR ART. 17 · UU PDP</span>
                </div>
                <h3 className="display-arch text-lg text-white">
                  {t("1-CLICK LEGAL TAKEDOWN KIT", "GENERATOR SURAT TAKEDOWN")}
                </h3>
                <p className="text-xs text-muted leading-relaxed">
                  {t(
                    "Auto-fills formal data-erasure notices with leaking file URLs plus direct Google Search personal-info removal links.",
                    "Otomatis menyusun surat penghapusan data resmi berisi URL pembocor plus tautan hapus link dari Google."
                  )}
                </p>
              </div>

              <div className="p-6 space-y-2 hover:bg-panel-2/60 transition-colors">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-2 mono text-[10px] text-ok tracking-widest uppercase">
                    <Lock size={13} aria-hidden="true" /> OUTPUT 04
                  </span>
                  <span className="mono text-[10px] text-dim">TENANT.MAPS · 0% PII</span>
                </div>
                <h3 className="display-arch text-lg text-white">
                  {t("ENCRYPTED WATCHDOG & 0%-PII CARD", "WATCHDOG TERENKRIPSI & KARTU 0%-PII")}
                </h3>
                <p className="text-xs text-muted leading-relaxed">
                  {t(
                    "Saves private monitoring inside z:<tid>:zerotrace_watchdog with optional Telegram alerts and a shareable 1200x630 PNG proof card.",
                    "Menyimpan pemantauan di z:<tid>:zerotrace_watchdog dengan notifikasi Telegram opsional dan kartu PNG 1200x630 siap bagikan."
                  )}
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* =================================================================== */}
        {/* 7. 4-VECTOR TECHNICAL SPECIFICATION MATRIX                          */}
        {/* =================================================================== */}
        <section
          id="vectors"
          className="zt-reveal w-full sm:w-[95%] xl:w-[90%] max-w-[1600px] mx-auto px-4 sm:px-8 lg:px-12 py-12 sm:py-14 sm:border-x border-b border-line bp-cross space-y-6"
        >
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <span className="label text-ok">
                {t("MULTI-VECTOR INTELLIGENCE ENGINE", "MESIN INTELIJEN MULTI-VEKTOR")}
              </span>
              <h2 className="display-arch text-2xl sm:text-5xl text-white mt-1">
                {t("100% LIVE PUBLIC APIS.", "100% API PUBLIK NYATA.")}{" "}
                <span className="text-ok">{t("ANTI-FALSE-POSITIVE.", "ANTI-FALSE-POSITIVE.")}</span>
              </h2>
            </div>
            <span className="mono text-[11px] text-dim uppercase">
              zerotrace_enclave.wasm · 374.3 KB
            </span>
          </div>

          {/* Mobile Stacked Cards */}
          <div className="grid gap-3 md:hidden">
            {[
              {
                vec: "01 · FULL-NAME & HANDLE DORKS",
                src: "Serper.dev / Brave Search (PDF, XLSX, DOCX, CSV, CV, Pastes)",
                fp: "Exact-phrase match + homonym corroboration check",
                gate: "Locked behind T3 TEE Email-OTP Ownership Grant",
                leak: "0 BYTES",
              },
              {
                vec: "02 · BREACH & PASSWORD HASH",
                src: "XposedOrNot Breach API + HIBP SHA-1 Range API",
                fp: "HTTP-200 sentinel & Add-Padding zero-count filter",
                gate: "Browser WebCrypto SHA-1 (only 5-hex prefix sent)",
                leak: "0 BYTES",
              },
              {
                vec: "03 · USERNAME & GIT COMMITS",
                src: "GitHub, GitLab, HackerNews, Reddit, npm, Keybase, Gravatar",
                fp: "Verified commit author.login & exact npm maintainer",
                gate: "Commit emails masked inside WASM enclave RAM",
                leak: "0 BYTES",
              },
              {
                vec: "04 · DOMAIN ATTACK SURFACE",
                src: "crt.sh Certificate Transparency + Cloudflare DoH TXT",
                fp: "Strict FQDN suffix & wildcard cert deduplication",
                gate: "32-byte Merkle receipt via set_claims_digest",
                leak: "0 BYTES",
              },
            ].map((row) => (
              <div key={row.vec} className="border border-line bg-panel p-4 mono text-xs space-y-2">
                <div className="flex items-center justify-between gap-2 border-b border-line pb-2">
                  <span className="font-bold text-white">{row.vec}</span>
                  <span className="text-ok font-bold text-[10.5px] shrink-0">{row.leak}</span>
                </div>
                <div className="text-[11px] text-muted">
                  <span className="text-dim block uppercase text-[9.5px]">{t("Source", "Sumber")}</span>
                  {row.src}
                </div>
                <div className="text-[11px] text-muted">
                  <span className="text-dim block uppercase text-[9.5px]">Anti-False-Positive</span>
                  {row.fp}
                </div>
                <div className="text-[11px] text-text">
                  <span className="text-dim block uppercase text-[9.5px]">T3 TEE Guard</span>
                  {row.gate}
                </div>
              </div>
            ))}
          </div>

          <div className="hidden md:block overflow-x-auto border border-line">
            <table className="w-full text-left border-collapse mono text-xs">
              <thead>
                <tr className="border-b border-line text-[10.5px] uppercase tracking-wider text-muted">
                  <th className="p-3.5 bg-ok text-black font-bold">
                    {t("SCAN VECTOR", "VEKTOR SCAN")}
                  </th>
                  <th className="p-3.5 border-l border-line">
                    {t("LEGAL DATA SOURCE", "SUMBER DATA RESMI")}
                  </th>
                  <th className="p-3.5 border-l border-line">
                    {t("ANTI-FALSE-POSITIVE FILTER", "FILTER ANTI-FALSE-POSITIVE")}
                  </th>
                  <th className="p-3.5 border-l border-line">
                    {t("T3 TEE PRIVACY GUARD", "PROTEKSI PRIVASI T3 TEE")}
                  </th>
                  <th className="p-3.5 border-l border-line text-right">
                    {t("RAW PII TO AI", "PII MENTAH KE AI")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {[
                  {
                    vec: "01 · FULL-NAME & HANDLE DORKS",
                    src: "Serper.dev / Brave Search (PDF, XLSX, DOCX, CSV, CV, Pastes)",
                    fp: "Exact-phrase match + homonym corroboration check",
                    gate: "Locked behind T3 TEE Email-OTP Ownership Grant",
                    leak: "0 BYTES",
                  },
                  {
                    vec: "02 · BREACH & PASSWORD HASH",
                    src: "XposedOrNot Breach API + HIBP SHA-1 Range API",
                    fp: "HTTP-200 sentinel & Add-Padding zero-count filter",
                    gate: "Browser WebCrypto SHA-1 (only 5-hex prefix sent)",
                    leak: "0 BYTES",
                  },
                  {
                    vec: "03 · USERNAME & GIT COMMITS",
                    src: "GitHub, GitLab, HackerNews, Reddit, npm, Keybase, Gravatar",
                    fp: "Verified commit author.login & exact npm maintainer",
                    gate: "Commit emails masked inside WASM enclave RAM",
                    leak: "0 BYTES",
                  },
                  {
                    vec: "04 · DOMAIN ATTACK SURFACE",
                    src: "crt.sh Certificate Transparency + Cloudflare DoH TXT",
                    fp: "Strict FQDN suffix & wildcard cert deduplication",
                    gate: "32-byte Merkle receipt via set_claims_digest",
                    leak: "0 BYTES",
                  },
                ].map((row) => (
                  <tr key={row.vec} className="hover:bg-panel-2 transition-colors">
                    <td className="p-3.5 font-semibold text-white">{row.vec}</td>
                    <td className="p-3.5 border-l border-line text-muted">{row.src}</td>
                    <td className="p-3.5 border-l border-line text-muted">{row.fp}</td>
                    <td className="p-3.5 border-l border-line text-text">{row.gate}</td>
                    <td className="p-3.5 border-l border-line text-right text-ok font-bold">
                      {row.leak}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* =================================================================== */}
        {/* 8. FINAL CALL TO ACTION                                             */}
        {/* =================================================================== */}
        <section className="zt-reveal w-full sm:w-[95%] xl:w-[90%] max-w-[1600px] mx-auto px-4 sm:px-8 lg:px-12 py-12 sm:py-16 sm:border-x border-b border-line bp-cross">
          <div className="flex flex-col lg:flex-row items-start lg:items-end justify-between gap-8">
            <div className="space-y-3">
              <span className="label text-ok">
                {t("ZERO SIGN-UP FRICTION · AUTO T3 DID", "TANPA DAFTAR AKUN · AUTO T3 DID")}
              </span>
              <h2 className="display-arch text-3xl sm:text-5xl leading-[1.08] text-white">
                <span className="block">
                  {t("CHECK WHAT THE INTERNET", "LIHAT APA YANG BOCOR")}
                </span>
                <span className="block sm:pl-12">
                  {t("KNOWS ABOUT YOU,", "TENTANG IDENTITASMU,")}
                </span>
                <span className="block text-ok">
                  {t("WITHOUT EXPOSING IT.", "TANPA MEMBOCORKANNYA.")}
                </span>
              </h2>
            </div>

            <div className="flex flex-wrap gap-3">
              <Link href="/console" className="btn btn-primary min-h-[44px] !px-7 !py-3.5 !text-xs">
                <Radar size={15} aria-hidden="true" />
                {t("Scan My Digital Footprint", "Mulai Cek Jejak Digital Saya")}
              </Link>
              <Link href="/metrics" className="btn min-h-[44px] !px-6 !py-3.5 !text-xs">
                {t("Live T3 Enclave Telemetry", "Telemetri Live Enclave T3")}
              </Link>
            </div>
          </div>
        </section>

      </main>

      {/* ===================================================================== */}
      {/* 10. TAILORED ZEROTRACE FOOTER WITH CUSTOM VECTOR LOGO EMBLEM          */}
      {/* ===================================================================== */}
      <footer className="w-full sm:w-[95%] xl:w-[90%] max-w-[1600px] mx-auto px-4 sm:px-8 lg:px-12 py-10 sm:py-12 sm:border-x border-line">
        <div className="grid md:grid-cols-12 gap-8 items-start">
          <div className="md:col-span-5 space-y-3">
            <ZeroTraceLogo
              size={48}
              showWordmark
              subtitle="CONFIDENTIAL SELF-OSINT & DORKING DEFENSE"
            />
            <p className="mono text-[11px] text-dim max-w-sm leading-relaxed pt-1">
              {t(
                "Autonomous personal data-exposure defense agent running on Terminal 3 Network Trusted Execution Environments (wasm32-wasip2).",
                "Agen pertahanan kebocoran data pribadi otonom yang berjalan di atas Trusted Execution Environment Terminal 3 Network (wasm32-wasip2)."
              )}
            </p>
          </div>

          <div className="md:col-span-7 grid grid-cols-2 sm:grid-cols-3 gap-6 mono text-xs">
            <div className="space-y-2">
              <div className="label">ZEROTRACE</div>
              <ul className="space-y-1.5 text-muted">
                <li>
                  <Link href="/console" className="hover:text-ok">
                    {t("Self-OSINT Scanner", "Pemindai Self-OSINT")}
                  </Link>
                </li>
                <li>
                  <Link href="/metrics" className="hover:text-ok">
                    {t("Enclave Telemetry (/metrics)", "Telemetri Enclave (/metrics)")}
                  </Link>
                </li>
                <li>
                  <a href="#redactor" className="hover:text-ok">
                    {t("Live PII Redactor", "Simulator Sensor PII")}
                  </a>
                </li>
              </ul>
            </div>

            <div className="space-y-2">
              <div className="label">TERMINAL 3 NETWORK</div>
              <ul className="space-y-1.5 text-muted">
                <li>
                  <a
                    href="https://docs.terminal3.io"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="hover:text-ok"
                  >
                    docs.terminal3.io
                  </a>
                </li>
                <li>
                  <a
                    href="https://www.terminal3.io/claim-page"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="hover:text-ok"
                  >
                    T3N Claim Page
                  </a>
                </li>
                <li>
                  <a
                    href="https://t.me/terminal3developer"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="hover:text-ok"
                  >
                    Developer Community
                  </a>
                </li>
              </ul>
            </div>

            <div className="col-span-2 sm:col-span-1 space-y-2">
              <div className="label">ENCLAVE PROOF</div>
              <p className="text-[11px] text-dim leading-relaxed">
                T3N CONTRACT #1265
                <br />
                WASM32-WASIP2 TEE
                <br />
                0% PII PERSISTENCE
              </p>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}
