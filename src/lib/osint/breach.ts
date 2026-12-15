/**
 * Vector 2: Real Email Breach Metadata (XposedOrNot Official Public API)
 * & Password Hash K-Anonymity Verification (HIBP Pwned Passwords Range API).
 *
 * Anti-False-Positive Protections:
 * - Explicitly filters out "Not found" / "No breaches" sentinel strings returned with HTTP 200.
 * - Requires valid breach identifier strings (>= 2 chars, non-error tokens).
 */
import crypto from "node:crypto";
import type { RawFindingInput } from "@/types/zerotrace";

interface XonBreachDetail {
  breach?: string;
  domain?: string;
  industry?: string;
  xposed_date?: string;
  xposed_data?: string;
  xposed_records?: number;
  details?: string;
  password_risk?: string;
}

function isRealBreachName(name?: string): name is string {
  if (!name) return false;
  const trimmed = name.trim();
  if (trimmed.length < 2) return false;
  const lower = trimmed.toLowerCase();
  return !["not found", "notfound", "none", "null", "no breaches", "error"].includes(lower);
}

export async function checkEmailBreaches(email?: string): Promise<{
  executed: boolean;
  breachesFound: number;
  findings: RawFindingInput[];
}> {
  const clean = email?.trim().toLowerCase();
  if (!clean || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(clean)) {
    return { executed: false, breachesFound: 0, findings: [] };
  }

  const findings: RawFindingInput[] = [];

  try {
    const analyticsUrl = `https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(clean)}`;
    const res = await fetch(analyticsUrl, {
      headers: {
        Accept: "application/json",
        "User-Agent": "ZeroTrace-T3N-Confidential-OSINT/1.0",
      },
      signal: AbortSignal.timeout(9000),
    });

    if (res.status === 404) {
      return { executed: true, breachesFound: 0, findings: [] };
    }

    if (res.ok) {
      const data = (await res.json()) as {
        Error?: string;
        ExposedBreaches?: {
          breaches_details?: XonBreachDetail[];
        };
        BreachesSummary?: {
          site?: string;
        };
      };

      if (data.Error && /not found/i.test(data.Error)) {
        return { executed: true, breachesFound: 0, findings: [] };
      }

      const details = (data.ExposedBreaches?.breaches_details || []).filter((b) =>
        isRealBreachName(b.breach)
      );
      if (details.length > 0) {
        details.slice(0, 12).forEach((b, idx) => {
          const breachName = b.breach!;
          const exposedClasses = b.xposed_data || "Email addresses";
          const year = b.xposed_date || "Unknown Year";
          const risk = b.password_risk ? ` | Password Risk: ${b.password_risk}` : "";

          const domainNote = b.domain
            ? ` (Origin domain: ${b.domain.replace(/^https?:\/\//, "")})`
            : "";

          findings.push({
            id: `breach-xon-${idx}`,
            vector: "email_breach",
            badge: "BREACH",
            title: `Data Breach: ${breachName} (${year})`,
            // Always link safely to XposedOrNot's breach directory instead of defunct/seized breached domains
            source_url: `https://xposedornot.com/breaches#${encodeURIComponent(breachName)}`,
            snippet: `Selector ${clean} confirmed in ${breachName}${domainNote} (${b.industry || "Verified Breach Corpus"}). Exposed data classes: ${exposedClasses}${risk}. ${b.details ? b.details.slice(0, 180) : ""}`.trim(),
            source_label: "XposedOrNot Breach Intelligence",
            published_date: year,
            metadata_tags: exposedClasses
              .split(/[;,]/)
              .map((s) => s.trim())
              .filter(Boolean)
              .slice(0, 6),
          });
        });

        return {
          executed: true,
          breachesFound: details.length,
          findings,
        };
      }

      const siteStr = data.BreachesSummary?.site?.trim();
      if (siteStr) {
        const sites = siteStr
          .split(";")
          .map((s) => s.trim())
          .filter(isRealBreachName);
        if (sites.length > 0) {
          sites.slice(0, 10).forEach((site, idx) => {
            findings.push({
              id: `breach-summary-${idx}`,
              vector: "email_breach",
              badge: "BREACH",
              title: `Confirmed Data Breach Record: ${site}`,
              source_url: "https://xposedornot.com",
              snippet: `Email selector ${clean} confirmed in historical breach dataset "${site}" via XposedOrNot index.`,
              source_label: "XposedOrNot Breach Index",
              published_date: null,
              metadata_tags: ["breach", site],
            });
          });
          return { executed: true, breachesFound: sites.length, findings };
        }
      }
    }

    const checkRes = await fetch(
      `https://api.xposedornot.com/v1/check-email/${encodeURIComponent(clean)}`,
      {
        headers: {
          Accept: "application/json",
          "User-Agent": "ZeroTrace-T3N-Confidential-OSINT/1.0",
        },
        signal: AbortSignal.timeout(7000),
      }
    );

    if (checkRes.ok) {
      const checkJson = (await checkRes.json()) as {
        Error?: string;
        breaches?: string[][] | string[];
      };
      if (checkJson.Error) {
        return { executed: true, breachesFound: 0, findings: [] };
      }
      const rawList = (
        Array.isArray(checkJson.breaches?.[0])
          ? (checkJson.breaches![0] as string[])
          : ((checkJson.breaches as string[]) || [])
      ).filter(isRealBreachName);

      rawList.slice(0, 10).forEach((site, idx) => {
        findings.push({
          id: `breach-check-${idx}`,
          vector: "email_breach",
          badge: "BREACH",
          title: `Confirmed Data Breach Record: ${site}`,
          source_url: "https://xposedornot.com",
          snippet: `Verified email ${clean} present in public breach corpus "${site}".`,
          source_label: "XposedOrNot Breach API",
          published_date: null,
          metadata_tags: ["breach", site],
        });
      });
      return { executed: true, breachesFound: rawList.length, findings };
    }

    return { executed: true, breachesFound: 0, findings: [] };
  } catch {
    return { executed: true, breachesFound: 0, findings: [] };
  }
}

export async function checkPasswordKAnonymity(params: {
  sha1Prefix?: string;
  sha1Suffix?: string;
}): Promise<{
  checked: boolean;
  pwnedCount: number | null;
  finding: RawFindingInput | null;
}> {
  const prefix = params.sha1Prefix?.trim().toUpperCase();
  const suffix = params.sha1Suffix?.trim().toUpperCase();

  if (!prefix || !suffix || !/^[0-9A-F]{5}$/.test(prefix) || !/^[0-9A-F]{35}$/.test(suffix)) {
    return { checked: false, pwnedCount: null, finding: null };
  }

  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
    headers: {
      "Add-Padding": "true",
      "User-Agent": "ZeroTrace-T3N-Confidential-OSINT/1.0",
    },
    signal: AbortSignal.timeout(7000),
  });

  if (!res.ok) {
    return { checked: false, pwnedCount: null, finding: null };
  }

  const body = await res.text();
  for (const line of body.split(/\r?\n/)) {
    const [hashSuffix, countStr] = line.split(":");
    // HIBP Add-Padding adds fake entries with count "0" — strictly require count > 0!
    if (hashSuffix?.trim().toUpperCase() === suffix) {
      const count = Number.parseInt(countStr?.trim() || "0", 10);
      if (count > 0) {
        return {
          checked: true,
          pwnedCount: count,
          finding: {
            id: "hibp-kanon-exposure",
            vector: "password_hash",
            badge: "PASSWORD",
            title: `Compromised Password Hash (k-Anonymity Prefix ${prefix}***)`,
            source_url: "https://haveibeenpwned.com/Passwords",
            snippet: `Zero-knowledge k-anonymity range check matched this credential hash ${count.toLocaleString()} times in global breach corpora. Plaintext password was never transmitted.`,
            source_label: "HIBP Pwned Passwords (k-Anonymity)",
            published_date: null,
            metadata_tags: ["k-anonymity", "password", "credential-stuffing"],
          },
        };
      }
    }
  }

  return { checked: true, pwnedCount: 0, finding: null };
}

export function checkGravatarHash(email: string): string {
  return crypto.createHash("md5").update(email.trim().toLowerCase()).digest("hex");
}
