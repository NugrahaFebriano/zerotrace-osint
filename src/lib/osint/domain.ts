/**
 * Vector 4: Optional Personal / Business Domain Attack Surface
 *
 * 1. Certificate Transparency (`crt.sh` JSON feed) -> detects forgotten subdomains & shadow infra
 * 2. DNS-over-HTTPS (`cloudflare-dns.com/dns-query`) -> inspects live SPF & DMARC policies
 */
import type { RawFindingInput } from "@/types/zerotrace";

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

async function queryDohTxt(fqdn: string): Promise<string[]> {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(fqdn)}&type=TXT`;
  const res = await fetch(url, {
    headers: { Accept: "application/dns-json" },
    signal: AbortSignal.timeout(6500),
  });
  if (!res.ok) return [];
  const data = (await res.json()) as { Answer?: DohAnswer[] };
  return (data.Answer || []).map((a) => a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, ""));
}

export async function scanDomainSurface(rawDomain?: string): Promise<{
  executed: boolean;
  subdomainsCount: number;
  spfPresent: boolean | null;
  dmarcPresent: boolean | null;
  findings: RawFindingInput[];
}> {
  if (!rawDomain?.trim()) {
    return {
      executed: false,
      subdomainsCount: 0,
      spfPresent: null,
      dmarcPresent: null,
      findings: [],
    };
  }

  const domain = rawDomain
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]!
    .replace(/^\*\./, "");

  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) {
    return {
      executed: false,
      subdomainsCount: 0,
      spfPresent: null,
      dmarcPresent: null,
      findings: [],
    };
  }

  const findings: RawFindingInput[] = [];
  let subdomainsCount = 0;
  let spfPresent = false;
  let dmarcPresent = false;

  const [ctResult, spfResult, dmarcResult] = await Promise.allSettled([
    (async () => {
      const res = await fetch(
        `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`,
        {
          headers: {
            Accept: "application/json",
            "User-Agent": "ZeroTrace-T3N-Confidential-OSINT/1.0",
          },
          signal: AbortSignal.timeout(8500),
        }
      );
      if (!res.ok) return [] as string[];
      const rows = (await res.json()) as Array<{ name_value?: string }>;
      const subs = new Set<string>();
      for (const row of rows) {
        for (const entry of (row.name_value || "").split(/\r?\n/)) {
          const clean = entry.trim().toLowerCase().replace(/^\*\./, "");
          if (clean && clean.endsWith(domain) && clean !== domain) {
            subs.add(clean);
          }
        }
      }
      return Array.from(subs);
    })(),
    queryDohTxt(domain),
    queryDohTxt(`_dmarc.${domain}`),
  ]);

  if (ctResult.status === "fulfilled" && ctResult.value.length > 0) {
    const subs = ctResult.value;
    subdomainsCount = subs.length;
    const sensitiveKeywords = ["dev", "staging", "admin", "vpn", "api", "internal", "mail", "test", "git"];
    const riskySubs = subs.filter((s) =>
      sensitiveKeywords.some((kw) => s.startsWith(`${kw}.`) || s.includes(`-${kw}.`))
    );
    const preview = (riskySubs.length > 0 ? riskySubs : subs).slice(0, 8).join(", ");

    findings.push({
      id: `dom-ct-${domain}`,
      vector: "domain_surface",
      badge: "DOMAIN",
      title: `Certificate Transparency Exposes ${subs.length} Subdomains on ${domain}`,
      source_url: `https://crt.sh/?q=%25.${encodeURIComponent(domain)}`,
      snippet:
        riskySubs.length > 0
          ? `Public CT logs reveal ${riskySubs.length} high-interest infrastructure subdomains (${preview}) among ${subs.length} total certificates.`
          : `Public CT logs enumerate ${subs.length} historical/active subdomains (${preview}).`,
      source_label: "crt.sh Certificate Transparency",
      published_date: null,
      metadata_tags: ["crt.sh", "subdomains", ...(riskySubs.length > 0 ? ["shadow-infra"] : [])],
    });
  }

  if (spfResult.status === "fulfilled") {
    const spfRecord = spfResult.value.find((txt) => txt.toLowerCase().startsWith("v=spf1"));
    spfPresent = Boolean(spfRecord);
    if (!spfRecord) {
      findings.push({
        id: `dom-spf-missing-${domain}`,
        vector: "domain_surface",
        badge: "DOMAIN",
        title: `No SPF Record Published on ${domain}`,
        source_url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=TXT`,
        snippet: `Domain ${domain} lacks a v=spf1 TXT policy, enabling trivial email spoofing and impersonation attacks against contacts.`,
        source_label: "Cloudflare DoH DNS Audit",
        published_date: null,
        metadata_tags: ["no spf", "email-spoofing"],
      });
    } else if (spfRecord.includes("+all") || spfRecord.includes("?all")) {
      findings.push({
        id: `dom-spf-weak-${domain}`,
        vector: "domain_surface",
        badge: "DOMAIN",
        title: `Permissive SPF Policy on ${domain}`,
        source_url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=TXT`,
        snippet: `SPF record (${spfRecord.slice(0, 120)}) uses neutral/pass-all qualifier instead of strict -all/~all.`,
        source_label: "Cloudflare DoH DNS Audit",
        published_date: null,
        metadata_tags: ["weak-spf", "dns"],
      });
    }
  }

  if (dmarcResult.status === "fulfilled") {
    const dmarcRecord = dmarcResult.value.find((txt) => txt.toLowerCase().startsWith("v=dmarc1"));
    dmarcPresent = Boolean(dmarcRecord);
    if (!dmarcRecord) {
      findings.push({
        id: `dom-dmarc-missing-${domain}`,
        vector: "domain_surface",
        badge: "DOMAIN",
        title: `Missing DMARC Policy (_dmarc.${domain})`,
        source_url: `https://cloudflare-dns.com/dns-query?name=_dmarc.${encodeURIComponent(domain)}&type=TXT`,
        snippet: `No _dmarc.${domain} TXT policy exists. Attackers can forge spear-phishing emails impersonating @${domain} without quarantine or rejection.`,
        source_label: "Cloudflare DoH DNS Audit",
        published_date: null,
        metadata_tags: ["missing dmarc", "spear-phishing"],
      });
    } else if (/p\s*=\s*none/i.test(dmarcRecord)) {
      findings.push({
        id: `dom-dmarc-none-${domain}`,
        vector: "domain_surface",
        badge: "DOMAIN",
        title: `Monitor-Only DMARC Policy (p=none) on ${domain}`,
        source_url: `https://cloudflare-dns.com/dns-query?name=_dmarc.${encodeURIComponent(domain)}&type=TXT`,
        snippet: `DMARC record (${dmarcRecord.slice(0, 120)}) is set to p=none and does not block spoofed emails.`,
        source_label: "Cloudflare DoH DNS Audit",
        published_date: null,
        metadata_tags: ["dmarc-none", "dns"],
      });
    }
  }

  return {
    executed: true,
    subdomainsCount,
    spfPresent,
    dmarcPresent,
    findings,
  };
}
