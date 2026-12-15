import { NextResponse } from "next/server";
import { runDefensiveDorking } from "@/lib/osint/dorking";
import { checkEmailBreaches, checkPasswordKAnonymity } from "@/lib/osint/breach";
import { scanCrossPlatformFootprint } from "@/lib/osint/footprint";
import { scanDomainSurface } from "@/lib/osint/domain";
import { enclaveScrubAndScore } from "@/lib/t3/t3n-service";
import { computeOwnershipGrantHash, normalizeDidHex } from "@/lib/t3/enclave-engine";
import { runZeroPiiAiAnalyst } from "@/lib/ai/analyst";
import type { RawFindingInput, ScanAuditResponse } from "@/types/zerotrace";

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as {
      callerDid: string;
      fullName?: string;
      email?: string;
      username?: string;
      domain?: string;
      fullNameDorkingEnabled?: boolean;
      ownershipGrantHash?: string;
      passwordSha1Prefix?: string;
      passwordSha1Suffix?: string;
      completedRemediationIds?: string[];
    };

    if (!body.callerDid?.trim()) {
      return NextResponse.json(
        { error: "Authenticated T3 DID (callerDid) is required to run enclave OSINT" },
        { status: 401 }
      );
    }

    const hasAnySelector = Boolean(
      body.fullName?.trim() ||
        body.email?.trim() ||
        body.username?.trim() ||
        body.domain?.trim() ||
        body.passwordSha1Prefix?.trim()
    );

    if (!hasAnySelector) {
      return NextResponse.json(
        { error: "Provide at least one selector (Verified Full Name, Email, Username, or Domain)" },
        { status: 400 }
      );
    }

    const wantsFullNameDork = Boolean(body.fullNameDorkingEnabled && body.fullName?.trim());

    // Pre-check Anti-Doxxing Mandate BEFORE firing external search APIs so third-party names
    // are NEVER even queried against Google/Brave without a valid T3 TEE ownership grant!
    if (wantsFullNameDork) {
      if (!body.email?.trim() || !body.ownershipGrantHash?.trim()) {
        return NextResponse.json(
          {
            error:
              "ANTI_DOXXING_VIOLATION: Deep Full-Name Dorking is locked by Terminal 3 TEE Self-Ownership Mandate. Verify identity ownership first.",
          },
          { status: 403 }
        );
      }
      const expectedGrant = computeOwnershipGrantHash(
        normalizeDidHex(body.callerDid),
        body.fullName!,
        body.email
      );
      if (body.ownershipGrantHash.trim() !== expectedGrant) {
        return NextResponse.json(
          {
            error:
              "ANTI_DOXXING_VIOLATION: Ownership grant hash does not match (callerDid, fullName, email). Third-party dorking refused.",
          },
          { status: 403 }
        );
      }
    }

    // Execute all 4 real public OSINT vectors concurrently (with cross-selector anti-false-positive context)
    const [dorkRes, breachRes, pwdRes, footprintRes, domainRes] = await Promise.all([
      runDefensiveDorking({
        fullName: body.fullName,
        email: body.email,
        username: body.username,
        domain: body.domain,
        fullNameVerified: wantsFullNameDork,
      }),
      checkEmailBreaches(body.email),
      checkPasswordKAnonymity({
        sha1Prefix: body.passwordSha1Prefix,
        sha1Suffix: body.passwordSha1Suffix,
      }),
      scanCrossPlatformFootprint({
        username: body.username,
        email: body.email,
        fullName: body.fullName,
        domain: body.domain,
      }),
      scanDomainSurface(body.domain),
    ]);

    const combinedFindings: RawFindingInput[] = [
      ...dorkRes.findings,
      ...breachRes.findings,
      ...(pwdRes.finding ? [pwdRes.finding] : []),
      ...footprintRes.findings,
      ...domainRes.findings,
    ];

    // Pass raw findings into T3 TEE (`zerotrace-enclave::scrub-and-score`) for
    // hardware/WASM PII redaction, attack-path graph construction, scoring & Merkle claims digest
    const { evaluation, receipt } = await enclaveScrubAndScore({
      callerDid: body.callerDid,
      fullName: body.fullName,
      email: body.email,
      username: body.username,
      domain: body.domain,
      fullNameDorkingEnabled: wantsFullNameDork,
      ownershipGrantHash: body.ownershipGrantHash,
      passwordPwnedCount: pwdRes.pwnedCount,
      completedRemediationIds: body.completedRemediationIds || [],
      rawFindings: combinedFindings,
    });

    // Downstream AI Analyst ONLY sees the WASM-sanitized 0%-PII brief!
    const aiAnalysis = await runZeroPiiAiAnalyst(evaluation);

    const response: ScanAuditResponse = {
      evaluation,
      receipt,
      ai_analysis: aiAnalysis,
      vector_status: {
        dorking: {
          executed: dorkRes.queriesRun > 0,
          provider: dorkRes.provider,
          queries_run: dorkRes.queriesRun,
          hits: dorkRes.findings.length,
          note: dorkRes.note,
        },
        breach: {
          executed: breachRes.executed,
          provider: "xposedornot",
          breaches_found: breachRes.breachesFound,
          password_checked: pwdRes.checked,
          password_pwned_count: pwdRes.pwnedCount,
        },
        footprint: {
          executed: footprintRes.executed,
          platforms_checked: footprintRes.platformsChecked,
          profiles_matched: footprintRes.profilesMatched,
          git_emails_exposed: footprintRes.gitEmailsExposed,
        },
        domain: {
          executed: domainRes.executed,
          subdomains_ct_count: domainRes.subdomainsCount,
          spf_present: domainRes.spfPresent,
          dmarc_present: domainRes.dmarcPresent,
        },
      },
    };

    return NextResponse.json(response);
  } catch (err) {
    const msg = (err as Error).message || "OSINT Enclave scan failed";
    const code = msg.includes("ANTI_DOXXING_VIOLATION") ? 403 : 500;
    return NextResponse.json({ error: msg }, { status: code });
  }
}
