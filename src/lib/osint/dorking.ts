/**
 * Vector 1: Smart Full-Name & Handle Defensive Dorking (Anti-False-Positive Hardened)
 * Uses official Serper.dev Google Search API or Brave Search API (100% legal API, zero scraping/CAPTCHA).
 *
 * Anti-False-Positive Protections:
 * 1. Exact-Phrase Verification: Rejects search engine "fuzzy fallback" results where Google/Brave
 *    silently dropped quotes and returned pages not actually containing the full name or handle.
 * 2. Noise Domain Filtering: Drops generic aggregator/dictionary/tag spam pages.
 * 3. Corroboration Tagging: Distinguishes high-confidence leaks (matching email domain, handle,
 *    personal domain, or explicit PII patterns) from uncorroborated common-name homonyms.
 */
import type { FindingBadge, RawFindingInput, VectorKind } from "@/types/zerotrace";

interface DorkQuerySpec {
  idPrefix: string;
  vector: VectorKind;
  label: string;
  query: string;
  requiredPhrase: string;
  alternatePhrase?: string;
}

interface SearchHit {
  title: string;
  link: string;
  snippet: string;
  date?: string;
}

const NOISY_DOMAINS = [
  "pinterest.com",
  "tiktok.com/discover",
  "dictionary.com",
  "merriam-webster.com",
  "wikipedia.org/wiki/List_of",
  "ancestry.com/name-origin",
  "forebears.io/surnames",
  "names.org",
];

function detectBadge(url: string, title: string): FindingBadge {
  const target = `${url} ${title}`.toLowerCase();
  if (/\.pdf(\?|$|\b)/.test(target) || target.includes("[pdf]")) return "PDF";
  if (/\.xlsx?(\?|$|\b)/.test(target)) return "XLSX";
  if (/\.docx?(\?|$|\b)/.test(target)) return "DOCX";
  if (/\.csv(\?|$|\b)/.test(target)) return "CSV";
  return "WEB";
}

function normalizeForMatch(s: string): string {
  return s
    .toLowerCase()
    .replace(/[-_./]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function hitContainsExactSubject(
  hit: SearchHit,
  requiredPhrase: string,
  alternatePhrase?: string
): boolean {
  const haystack = normalizeForMatch(`${hit.title} ${hit.snippet} ${decodeURIComponent(hit.link)}`);
  const primary = normalizeForMatch(requiredPhrase);
  if (primary && haystack.includes(primary)) return true;
  if (alternatePhrase) {
    const alt = normalizeForMatch(alternatePhrase);
    if (alt && haystack.includes(alt)) return true;
  }
  return false;
}

function sanitizeResultUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    if (host.includes("google.") && (parsed.pathname === "/url" || parsed.pathname === "/goto")) {
      const target = parsed.searchParams.get("q") || parsed.searchParams.get("url");
      if (target && /^https?:\/\//i.test(target)) {
        return target.trim();
      }
      // Opaque internal Google redirect token (e.g. CAESbQ...) — drop so links are always clean
      return null;
    }
    return trimmed;
  } catch {
    return null;
  }
}

function isProfileFootprintHost(url: string): boolean {
  const lower = url.toLowerCase();
  return [
    "github.com/",
    "gitlab.com/",
    "linkedin.com/",
    "instagram.com/",
    "youtube.com/",
    "medium.com/",
    "dev.to/",
    "x.com/",
    "twitter.com/",
    "facebook.com/",
    "scholar.google.",
    "orcid.org/",
    "researchgate.net/",
  ].some((h) => lower.includes(h));
}

function isNoisyAggregator(url: string): boolean {
  const lower = url.toLowerCase();
  return NOISY_DOMAINS.some((d) => lower.includes(d));
}

function hasCorroboratingSignals(
  hit: SearchHit,
  params: { fullName?: string; email?: string; username?: string; domain?: string }
): boolean {
  const combined = `${hit.title} ${hit.snippet} ${hit.link}`.toLowerCase();
  if (params.email?.trim()) {
    const mail = params.email.trim().toLowerCase();
    const emailDomain = mail.split("@")[1];
    if (combined.includes(mail)) return true;
    // Institutional / custom email domain overlap (exclude generic freemail)
    if (
      emailDomain &&
      !["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com"].includes(emailDomain) &&
      combined.includes(emailDomain)
    ) {
      return true;
    }
  }
  if (params.username?.trim() && params.username.trim().length >= 4) {
    if (combined.includes(params.username.trim().toLowerCase())) return true;
  }
  if (params.domain?.trim()) {
    if (combined.includes(params.domain.trim().toLowerCase())) return true;
  }
  // Distinct 3+ token full-name match directly in page title or profile URL slug
  if (params.fullName?.trim()) {
    const nameTokens = normalizeForMatch(params.fullName).split(" ").filter((t) => t.length >= 3);
    if (nameTokens.length >= 3) {
      const normTitleAndUrl = normalizeForMatch(`${hit.title} ${decodeURIComponent(hit.link)}`);
      const exactJoined = nameTokens.join(" ");
      if (normTitleAndUrl.includes(exactJoined)) return true;
    }
  }
  // Explicit sensitive PII, academic, or personal-domain markers in snippet
  if (
    /\b(\d{16}|08\d{8,12}|\+628\d{7,11}|nik\b|nim\b|nip\b|tanggal lahir|alamat|curriculum vitae|universitas|mahasiswa|\.my\.id\b|\.ac\.id\b)/i.test(
      combined
    )
  ) {
    return true;
  }
  return false;
}

async function querySerper(query: string, apiKey: string): Promise<SearchHit[]> {
  const res = await fetch("https://google.serper.dev/search", {
    method: "POST",
    headers: {
      "X-API-KEY": apiKey,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ q: query, num: 8 }),
    signal: AbortSignal.timeout(9000),
  });

  if (!res.ok) {
    throw new Error(`Serper API HTTP ${res.status}`);
  }

  const data = (await res.json()) as {
    organic?: Array<{
      title?: string;
      link?: string;
      snippet?: string;
      date?: string;
    }>;
  };

  return (data.organic || [])
    .filter((item) => item.link && item.title)
    .map((item) => ({
      title: item.title!,
      link: item.link!,
      snippet: item.snippet || "",
      date: item.date,
    }));
}

async function queryBrave(query: string, apiKey: string): Promise<SearchHit[]> {
  const url = new URL("https://api.search.brave.com/res/v1/web/search");
  url.searchParams.set("q", query);
  url.searchParams.set("count", "6");

  const res = await fetch(url.toString(), {
    headers: {
      Accept: "application/json",
      "X-Subscription-Token": apiKey,
    },
    signal: AbortSignal.timeout(9000),
  });

  if (!res.ok) {
    throw new Error(`Brave Search API HTTP ${res.status}`);
  }

  const data = (await res.json()) as {
    web?: {
      results?: Array<{
        title?: string;
        url?: string;
        description?: string;
        page_age?: string;
      }>;
    };
  };

  return (data.web?.results || [])
    .filter((item) => item.url && item.title)
    .map((item) => ({
      title: item.title!,
      link: item.url!,
      snippet: item.description || "",
      date: item.page_age,
    }));
}

export async function runDefensiveDorking(params: {
  fullName?: string;
  email?: string;
  username?: string;
  domain?: string;
  fullNameVerified: boolean;
}): Promise<{
  findings: RawFindingInput[];
  provider: "serper" | "brave" | "unconfigured" | "skipped_unverified";
  queriesRun: number;
  filteredFalsePositives: number;
  note?: string;
}> {
  const serperKey = process.env.SERPER_API_KEY?.trim();
  const braveKey = process.env.BRAVE_SEARCH_API_KEY?.trim();

  if (!serperKey && !braveKey) {
    return {
      findings: [],
      provider: "unconfigured",
      queriesRun: 0,
      filteredFalsePositives: 0,
      note: "Add SERPER_API_KEY or BRAVE_SEARCH_API_KEY in .env.local to activate live Google/Brave defensive dorking.",
    };
  }

  const specs: DorkQuerySpec[] = [];
  const cleanName = params.fullName?.trim();
  const cleanEmail = params.email?.trim();
  const cleanHandle = params.username?.trim();

  if (cleanName && params.fullNameVerified) {
    specs.push({
      idPrefix: "dork-doc",
      vector: "dork_document",
      label: "Google Dork: Public Files (PDF/XLSX/XLS/DOCX/CSV)",
      query: `"${cleanName}" (filetype:pdf OR filetype:xlsx OR filetype:xls OR filetype:docx OR filetype:csv)`,
      requiredPhrase: cleanName,
    });

    specs.push({
      idPrefix: "dork-cloud",
      vector: "dork_repository",
      label: "Google Dork: Open Cloud Sheets, Drive, Notion, Trello & S3 Buckets",
      query: `"${cleanName}" (site:docs.google.com/spreadsheets OR site:drive.google.com/file OR site:notion.site OR site:trello.com OR site:s3.amazonaws.com OR site:storage.googleapis.com)`,
      requiredPhrase: cleanName,
    });

    specs.push({
      idPrefix: "dork-repo",
      vector: "dork_repository",
      label: "Google Dork: Document Repos, Issuu & CV Exposure",
      query: `"${cleanName}" (site:scribd.com OR site:studocu.com OR site:academia.edu OR site:issuu.com OR "curriculum vitae")`,
      requiredPhrase: cleanName,
    });

    specs.push({
      idPrefix: "dork-roster",
      vector: "dork_document",
      label: "Google Dork: Identity, KTP/NIK & Roster Leak Markers",
      query: `"${cleanName}" ("NIK" OR "NIM" OR "NIP" OR "No. HP" OR "Daftar Peserta" OR "Lampiran" OR "KTP")`,
      requiredPhrase: cleanName,
    });

    specs.push({
      idPrefix: "dork-gov-edu",
      vector: "dork_document",
      label: "Google Dork: Academic (.ac.id/.edu) & Government (.go.id) Portals",
      query: `"${cleanName}" (site:.ac.id OR site:.go.id OR site:.sch.id OR site:.edu)`,
      requiredPhrase: cleanName,
    });

    specs.push({
      idPrefix: "dork-web-footprint",
      vector: "dork_document",
      label: "Google Dork: Exact Full-Name Public Profiles, Domains & Web Exposure",
      query: `"${cleanName}"`,
      requiredPhrase: cleanName,
    });
  }

  const handleOrEmail = cleanEmail || cleanHandle;
  if (handleOrEmail && handleOrEmail.length >= 4) {
    const selectorClause =
      cleanEmail && cleanHandle && cleanHandle.length >= 4
        ? `("${cleanEmail}" OR "${cleanHandle}")`
        : `"${handleOrEmail}"`;
    specs.push({
      idPrefix: "dork-handle",
      vector: "dork_handle",
      label: "Google Dork: Pastes, Gists, SQL/ENV/BAK & Open Directories",
      query: `${selectorClause} (site:pastebin.com OR site:gist.github.com OR site:rentry.co OR filetype:env OR filetype:log OR filetype:sql OR filetype:bak OR intitle:"index of")`,
      requiredPhrase: handleOrEmail,
      alternatePhrase: cleanEmail && cleanHandle ? cleanHandle : undefined,
    });
  }

  if (specs.length === 0) {
    return {
      findings: [],
      provider: "skipped_unverified",
      queriesRun: 0,
      filteredFalsePositives: 0,
      note: "Verify self-ownership in T3 TEE to unlock Full-Name Defensive Dorking.",
    };
  }

  const provider: "serper" | "brave" = serperKey ? "serper" : "brave";
  const seenUrls = new Set<string>();
  const findings: RawFindingInput[] = [];
  let filteredFalsePositives = 0;

  const results = await Promise.allSettled(
    specs.map(async (spec) => {
      const hits = serperKey
        ? await querySerper(spec.query, serperKey)
        : await queryBrave(spec.query, braveKey!);
      return { spec, hits };
    })
  );

  for (const res of results) {
    if (res.status !== "fulfilled") continue;
    const { spec, hits } = res.value;
    hits.forEach((hit, idx) => {
      const cleanUrl = sanitizeResultUrl(hit.link);
      if (!cleanUrl || seenUrls.has(cleanUrl)) return;
      const normalizedHit: SearchHit = { ...hit, link: cleanUrl };

      // Guard 1: Reject noisy aggregator / name-dictionary SEO spam
      if (isNoisyAggregator(cleanUrl)) {
        filteredFalsePositives += 1;
        return;
      }

      // Guard 2: Reject search engine unquoted fuzzy fallbacks where subject phrase is absent
      if (!hitContainsExactSubject(normalizedHit, spec.requiredPhrase, spec.alternatePhrase)) {
        filteredFalsePositives += 1;
        return;
      }

      seenUrls.add(cleanUrl);

      const badge = detectBadge(cleanUrl, normalizedHit.title);
      const effectiveVector: VectorKind =
        spec.idPrefix === "dork-web-footprint" && badge === "WEB" && isProfileFootprintHost(cleanUrl)
          ? "username_footprint"
          : spec.vector;

      const corroborated = hasCorroboratingSignals(normalizedHit, {
        fullName: cleanName,
        email: cleanEmail,
        username: cleanHandle,
        domain: params.domain,
      });

      const tags = [
        provider,
        effectiveVector,
        corroborated ? "corroborated-match" : "homonym-possible",
      ];

      findings.push({
        id: `${spec.idPrefix}-${idx}-${findings.length}`,
        vector: effectiveVector,
        badge,
        title: corroborated ? normalizedHit.title : `${normalizedHit.title} [Verify Homonym]`,
        source_url: cleanUrl,
        snippet: normalizedHit.snippet || "Indexed public result matched exact defensive dork phrase.",
        source_label: corroborated ? spec.label : `${spec.label} · Uncorroborated Name Match`,
        published_date: normalizedHit.date || null,
        metadata_tags: tags,
      });
    });
  }

  return {
    findings,
    provider,
    queriesRun: specs.length,
    filteredFalsePositives,
    note:
      filteredFalsePositives > 0
        ? `Filtered ${filteredFalsePositives} non-exact / aggregator false-positive result(s).`
        : undefined,
  };
}
