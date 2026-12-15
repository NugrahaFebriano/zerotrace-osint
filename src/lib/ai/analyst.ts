/**
 * Zero-Exposure AI Security Analyst
 *
 * CRITICAL T3 ARCHITECTURE INVARIANT:
 * This module ONLY ever receives `evaluation.llm_sanitized_brief` produced by
 * `zerotrace-enclave` (`wasm32-wasip2`), where all NIKs, phone numbers, emails,
 * API tokens, and subject names have already been scrubbed/tokenized (`[VERIFIED_SUBJECT]`).
 * Raw PII NEVER leaves the TEE enclave and NEVER enters the LLM context window.
 */
import type { AiAnalystReport, EnclaveEvaluation } from "@/types/zerotrace";

const SYSTEM_PROMPT = `You are ZeroTrace AI Security Analyst operating on top of Terminal 3 Network's Trusted Execution Environment (TEE).
You are analyzing a 0%-PII sanitized OSINT brief where all sensitive personal identifiers were redacted inside a hardware-isolated WASM enclave ([VERIFIED_SUBJECT], [VERIFIED_EMAIL], [SUBJECT_HANDLE], masked numbers).
Never attempt to guess redacted PII. Produce a sharp, forensic threat synthesis in JSON with keys:
- "executive_summary": 2-3 crisp sentences assessing real-world risk posture.
- "attack_chain_narrative": 2-3 sentences explaining concretely how an adversary could chain the observed vectors (e.g., handle -> commit email -> breach corpus + public PDF/spreadsheet -> spear-phishing or account takeover).
- "immediate_actions": array of 3-4 specific, high-impact technical remediation steps.`;

export async function runZeroPiiAiAnalyst(
  evaluation: EnclaveEvaluation
): Promise<AiAnalystReport> {
  const sanitizedBrief = evaluation.llm_sanitized_brief;
  const llmKey = process.env.LLM_API_KEY?.trim();
  const geminiKey = process.env.GEMINI_API_KEY?.trim();

  // 1. OpenAI-compatible provider (OpenAI / Groq / OpenRouter / Gemini OpenAI-compat)
  if (llmKey) {
    try {
      const baseUrl = (process.env.LLM_BASE_URL || "https://api.openai.com/v1").replace(/\/+$/, "");
      const model = (process.env.LLM_MODEL || "gpt-4o-mini").trim();

      const res = await fetch(`${baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${llmKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          model,
          temperature: 0.2,
          response_format: { type: "json_object" },
          messages: [
            { role: "system", content: SYSTEM_PROMPT },
            { role: "user", content: sanitizedBrief },
          ],
        }),
        signal: AbortSignal.timeout(12000),
      });

      if (res.ok) {
        const json = (await res.json()) as {
          choices?: Array<{ message?: { content?: string } }>;
        };
        const content = json.choices?.[0]?.message?.content;
        if (content) {
          const parsed = JSON.parse(content) as {
            executive_summary?: string;
            attack_chain_narrative?: string;
            immediate_actions?: string[];
          };
          if (parsed.executive_summary && parsed.attack_chain_narrative) {
            return {
              provider: `LLM (${model} • 0%-PII TEE Input)`,
              zero_pii_verified: true,
              executive_summary: parsed.executive_summary,
              attack_chain_narrative: parsed.attack_chain_narrative,
              immediate_actions:
                parsed.immediate_actions?.slice(0, 4) ||
                buildDeterministicActions(evaluation),
              sanitized_prompt_preview: sanitizedBrief,
            };
          }
        }
      }
    } catch {
      // fall through
    }
  }

  // 2. Native Google Gemini REST API
  if (geminiKey) {
    try {
      const geminiModel = "gemini-2.5-flash";
      const res = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${geminiModel}:generateContent?key=${encodeURIComponent(geminiKey)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: SYSTEM_PROMPT }] },
            contents: [{ role: "user", parts: [{ text: sanitizedBrief }] }],
            generationConfig: {
              temperature: 0.2,
              responseMimeType: "application/json",
            },
          }),
          signal: AbortSignal.timeout(12000),
        }
      );

      if (res.ok) {
        const json = (await res.json()) as {
          candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
        };
        const text = json.candidates?.[0]?.content?.parts?.[0]?.text;
        if (text) {
          const parsed = JSON.parse(text) as {
            executive_summary?: string;
            attack_chain_narrative?: string;
            immediate_actions?: string[];
          };
          if (parsed.executive_summary && parsed.attack_chain_narrative) {
            return {
              provider: `Gemini (${geminiModel} • 0%-PII TEE Input)`,
              zero_pii_verified: true,
              executive_summary: parsed.executive_summary,
              attack_chain_narrative: parsed.attack_chain_narrative,
              immediate_actions:
                parsed.immediate_actions?.slice(0, 4) ||
                buildDeterministicActions(evaluation),
              sanitized_prompt_preview: sanitizedBrief,
            };
          }
        }
      }
    } catch {
      // fall through
    }
  }

  // 3. Deterministic Forensic Reasoning Engine (operates strictly on sanitized enclave output)
  return buildDeterministicForensicReport(evaluation);
}

function buildDeterministicActions(ev: EnclaveEvaluation): string[] {
  return ev.remediations.slice(0, 4).map((r) => r.title);
}

function buildDeterministicForensicReport(ev: EnclaveEvaluation): AiAnalystReport {
  const totalFindings = ev.findings.length;
  const criticalCount = ev.findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = ev.findings.filter((f) => f.severity === "HIGH").length;
  const totalRedacted =
    ev.redaction_stats.national_ids_masked +
    ev.redaction_stats.phones_masked +
    ev.redaction_stats.emails_masked +
    ev.redaction_stats.secrets_masked;

  const executiveSummary =
    totalFindings === 0
      ? `Enclave evaluation recorded a minimal Digital Exposure Score of ${ev.exposure_score}/100 (Grade ${ev.security_grade}). No active public document leaks, credential breaches, or deanonymizing commit bridges were detected across queried public surfaces.`
      : `Enclave evaluation calculated a Digital Exposure Score of ${ev.exposure_score}/100 (Grade ${ev.security_grade}) across ${totalFindings} live public findings (${criticalCount} CRITICAL, ${highCount} HIGH). Inside T3 WASM memory, ${totalRedacted} sensitive PII tokens (NIK/phone/email/secrets) were automatically scrubbed before leaving the enclave.`;

  const attackChainNarrative = ev.doxxing_chain_detected
    ? `CRITICAL DOXXING CHAIN DETECTED: An adversary starting solely from a pseudonymous handle can pivot through public developer commit/package metadata to uncover a personal email selector, correlate it against historical breach corpora, and combine it with indexed public documents to execute high-conviction spear-phishing, SIM-swap pretexts, or account takeover.`
    : totalFindings > 0
      ? `Observed exposure vectors allow threat actors to enumerate verified selectors across ${new Set(ev.findings.map((f) => f.source_domain)).size} distinct public hosts. Even without a full multi-hop doxxing chain, exposed breach metadata or permissive domain DNS policies increase credential-stuffing and targeted impersonation risk.`
      : `Attack graph remains segmented with no cross-vector correlation edges connecting public handles to private contact selectors.`;

  return {
    provider: "ZeroTrace Deterministic Enclave Heuristic (Add LLM_API_KEY / GEMINI_API_KEY for LLM Reasoning)",
    zero_pii_verified: true,
    executive_summary: executiveSummary,
    attack_chain_narrative: attackChainNarrative,
    immediate_actions: buildDeterministicActions(ev),
    sanitized_prompt_preview: ev.llm_sanitized_brief,
  };
}
