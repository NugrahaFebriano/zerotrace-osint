import type { Metadata } from "next";
import Link from "next/link";
import { ArrowRight, ShieldCheck } from "lucide-react";
import { ZeroTraceLogo } from "@/components/ZeroTraceLogo";

interface ShareSearchParams {
  score?: string;
  grade?: string;
  findings?: string;
  scrubbed?: string;
  digest?: string;
  chain?: string;
  lang?: string;
}

export async function generateMetadata({
  searchParams,
}: {
  searchParams: Promise<ShareSearchParams>;
}): Promise<Metadata> {
  const sp = await searchParams;
  const score = Math.min(100, Math.max(0, Number(sp.score || "18")));
  const grade = (sp.grade || "A").slice(0, 3).replace(/[^A-F+]/g, "") || "A";
  const findings = Math.max(0, Number(sp.findings || "0"));
  const scrubbed = Math.max(0, Number(sp.scrubbed || "0"));
  const digest = (sp.digest || "e3b0c44298fc1c149afb").replace(/[^0-9a-f]/gi, "").slice(0, 20);
  const chain = sp.chain === "1" ? "1" : "0";

  const qs = new URLSearchParams({
    score: String(score),
    grade,
    findings: String(findings),
    scrubbed: String(scrubbed),
    digest,
    chain,
  }).toString();

  const title = `ZeroTrace Defense Grade ${grade} (Exposure ${score}/100) | @terminal3io TEE`;
  const description = `Audited privately inside Terminal 3 Confidential WASM TEE: ${findings} public vectors checked, ${scrubbed} sensitive PII tokens scrubbed in enclave (0% raw data exposed).`;

  return {
    title,
    description,
    openGraph: {
      title,
      description,
      images: [
        {
          url: `/api/og?${qs}`,
          width: 1200,
          height: 630,
          type: "image/png",
          alt: title,
        },
      ],
    },
    twitter: {
      card: "summary_large_image",
      site: "@terminal3io",
      title,
      description,
      images: [`/api/og?${qs}`],
    },
  };
}

export default async function ShareLandingPage({
  searchParams,
}: {
  searchParams: Promise<ShareSearchParams>;
}) {
  const sp = await searchParams;
  const isId = sp.lang === "id";
  const score = Math.min(100, Math.max(0, Number(sp.score || "18")));
  const grade = (sp.grade || "A").slice(0, 3).replace(/[^A-F+]/g, "") || "A";
  const findings = Math.max(0, Number(sp.findings || "0"));
  const scrubbed = Math.max(0, Number(sp.scrubbed || "0"));
  const digest = (sp.digest || "e3b0c44298fc1c149afb").replace(/[^0-9a-f]/gi, "").slice(0, 20);
  const chain = sp.chain === "1" ? "1" : "0";

  const ogUrl = `/api/og?${new URLSearchParams({
    score: String(score),
    grade,
    findings: String(findings),
    scrubbed: String(scrubbed),
    digest,
    chain,
  }).toString()}`;

  return (
    <main className="min-h-screen flex flex-col justify-between px-4 py-8 max-w-4xl mx-auto w-full">
      <header className="flex items-center justify-between border-b border-line pb-4">
        <Link href="/">
          <ZeroTraceLogo size={32} showWordmark subtitle="T3N CONFIDENTIAL TEE" />
        </Link>
        <Link href="/metrics" className="mono text-xs text-muted hover:text-text">
          /metrics →
        </Link>
      </header>

      <section className="my-10 space-y-6">
        <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded border border-ok/40 bg-ok/10 mono text-xs text-ok">
          <ShieldCheck size={14} /> Anonymized T3 Enclave Attestation Proof (0% PII)
        </div>

        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-text">
          {isId ? "Hasil Audit Self-OSINT Terverifikasi di " : "Verified Confidential Self-OSINT Audit on "}
          <span className="text-ok">Terminal 3 Confidential TEE</span>
        </h1>

        <div className="panel p-3 overflow-hidden">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img
            src={ogUrl}
            alt="ZeroTrace Anonymized Enclave Card"
            className="w-full h-auto rounded border border-line"
          />
        </div>

        <div className="panel p-5 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div>
            <div className="text-sm font-medium text-text">
              {isId
                ? "Cek kebocoran dokumen publik (PDF/XLSX/CV), breach email, & git commit Anda sendiri."
                : "Audit your own public document leaks (PDF/XLSX/CV), data breaches, and Git commit email exposure."}
            </div>
            <div className="mono text-xs text-muted mt-1">
              {isId ? (
                <>
                  100% diproses dengan penyensoran PII di kontrak WASM{" "}
                  <code className="text-info">wasm32-wasip2</code> milik DID Anda sendiri.
                </>
              ) : (
                <>
                  100% processed with hardware/WASM PII redaction inside your own DID-scoped{" "}
                  <code className="text-info">wasm32-wasip2</code> enclave.
                </>
              )}
            </div>
          </div>
          <Link href="/console" className="btn btn-primary shrink-0">
            {isId ? "Audit Identitas Saya" : "Run My Confidential Audit"} <ArrowRight size={14} />
          </Link>
        </div>
      </section>

      <footer className="border-t border-line pt-4 mono text-[11px] text-dim flex flex-wrap justify-between gap-2">
        <span>ZeroTrace Confidential Self-OSINT</span>
        <span>Built on @terminal3io Agent Developer Kit</span>
      </footer>
    </main>
  );
}
