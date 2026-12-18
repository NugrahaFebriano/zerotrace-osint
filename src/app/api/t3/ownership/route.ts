import crypto from "node:crypto";
import { NextResponse } from "next/server";
import nodemailer from "nodemailer";
import {
  enclaveIssueOtpChallenge,
  enclaveVerifyOwnership,
} from "@/lib/t3/t3n-service";

const GENERIC_MAIL_DOMAINS = new Set([
  "gmail",
  "googlemail",
  "yahoo",
  "ymail",
  "outlook",
  "hotmail",
  "live",
  "msn",
  "icloud",
  "me",
  "mac",
  "proton",
  "protonmail",
  "pm",
  "aol",
  "zoho",
  "mail",
  "gmx",
  "yandex",
]);

/** Stores ONLY SHA-256 subject digests per callerDid (0% raw PII) to block multi-target stalking. */
const didSubjectLock = new Map<string, string>();

function hashSubjectForDid(callerDid: string, fullName: string): string {
  const normalized = fullName.trim().toLowerCase().replace(/\s+/g, " ");
  return crypto
    .createHash("sha256")
    .update(`${callerDid.toLowerCase()}::${normalized}`)
    .digest("hex");
}

/**
 * Anti-Doxxing Name-to-Email Affinity Gate:
 * Prevents someone from entering a stranger's fullName with their own unrelated active email.
 */
function verifyNameEmailAffinity(fullName: string, email: string): boolean {
  const parts = email.trim().toLowerCase().split("@");
  if (parts.length !== 2) return false;
  const localAlpha = parts[0].replace(/[^a-z]/g, "");
  const domainRoot = (parts[1].split(".")[0] || "").replace(/[^a-z]/g, "");
  const tokens = fullName
    .trim()
    .toLowerCase()
    .replace(/[^a-z\s]/g, " ")
    .split(/\s+/)
    .filter((t) => t.length >= 3);

  if (tokens.length === 0) return false;

  // 1. Direct token match in email local-part (e.g. "budi" or "santoso" in "budi.santoso99@gmail.com")
  if (tokens.some((tok) => localAlpha.includes(tok))) return true;

  // 2. Initial + surname or first name + initial (e.g. "bsantoso", "rpratama")
  if (tokens.length >= 2) {
    const first = tokens[0];
    const last = tokens[tokens.length - 1];
    if (localAlpha.includes(`${first[0]}${last.slice(0, 4)}`)) return true;
    if (localAlpha.includes(`${first.slice(0, 4)}${last[0]}`)) return true;
  }

  // 3. Personal/custom domain contains name token (e.g. "hello@budisantoso.id")
  if (domainRoot && !GENERIC_MAIL_DOMAINS.has(domainRoot)) {
    if (tokens.some((tok) => domainRoot.includes(tok))) return true;
  }

  return false;
}

const DISPOSABLE_MAIL_DOMAINS = new Set([
  "yopmail.com",
  "yopmail.fr",
  "yopmail.net",
  "mailinator.com",
  "guerrillamail.com",
  "guerrillamail.org",
  "guerrillamail.net",
  "guerrillamailblock.com",
  "sharklasers.com",
  "grr.la",
  "10minutemail.com",
  "10minutemail.net",
  "tempmail.com",
  "temp-mail.org",
  "temp-mail.io",
  "trashmail.com",
  "trashmail.me",
  "getnada.com",
  "dispostable.com",
  "mohmal.com",
  "maildrop.cc",
  "burnermail.io",
  "fakeinbox.com",
  "throwawaymail.com",
  "mintemail.com",
  "emailondeck.com",
  "harakirimail.com",
  "mailnesia.com",
  "mailcatch.com",
  "tempinbox.com",
  "mytemp.email",
  "inboxbear.com",
  "moakt.com",
]);

function isDisposableEmailDomain(email: string): boolean {
  const domain = (email.trim().toLowerCase().split("@")[1] || "").trim();
  if (!domain) return true;
  if (DISPOSABLE_MAIL_DOMAINS.has(domain)) return true;
  return Array.from(DISPOSABLE_MAIL_DOMAINS).some((d) => domain.endsWith(`.${d}`));
}

/** Per-IP sliding window rate limiter storing ONLY SHA-256 IP hashes (0% raw IP stored). */
const OTP_RATE_WINDOW_MS = 60 * 60 * 1000;
const OTP_RATE_MAX_PER_HOUR = 4;
const otpRateBuckets = new Map<string, number[]>();

function checkOtpRateLimit(req: Request, callerDid: string): boolean {
  const forwarded = req.headers.get("x-forwarded-for") || req.headers.get("x-real-ip") || callerDid;
  const clientIp = forwarded.split(",")[0].trim();
  const key = crypto.createHash("sha256").update(`zt-otp-rl::${clientIp}`).digest("hex");
  const now = Date.now();
  const recent = (otpRateBuckets.get(key) || []).filter((ts) => now - ts < OTP_RATE_WINDOW_MS);
  if (recent.length >= OTP_RATE_MAX_PER_HOUR) {
    otpRateBuckets.set(key, recent);
    return false;
  }
  recent.push(now);
  otpRateBuckets.set(key, recent);
  return true;
}

function buildOtpEmailContent(otpCode: string, callerDid: string) {
  const subject = `ZeroTrace Self-Ownership Verification Code: ${otpCode}`;
  const text =
    `ZeroTrace Confidential Self-OSINT\n\n` +
    `Your one-time T3 TEE verification code is: ${otpCode}\n\n` +
    `Bound to DID: ${callerDid}\n` +
    `This code expires in 10 minutes and is permanently destroyed inside the WASM enclave immediately upon verification.`;
  const html = `<div style="font-family:monospace;background:#090d16;color:#e2e8f0;padding:24px;border:1px solid #1e293b;border-radius:8px">
    <h2 style="color:#10b981;margin-top:0">ZeroTrace Confidential Self-OSINT</h2>
    <p>Your one-time enclave self-ownership verification code is:</p>
    <div style="font-size:28px;font-weight:bold;letter-spacing:6px;padding:14px;background:#0f172a;border:1px solid #10b981;color:#34d399;display:inline-block">${otpCode}</div>
    <p style="font-size:12px;color:#94a3b8;margin-top:16px">Bound to T3 DID: ${callerDid}<br/>Raw code is validated inside WASM TEE and immediately destroyed.</p>
  </div>`;
  return { subject, text, html };
}

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as
      | {
          action: "request_otp";
          callerDid: string;
          fullName: string;
          email: string;
        }
      | {
          action: "verify_otp";
          callerDid: string;
          fullName: string;
          email: string;
          otpCode: string;
        };

    if (!body.callerDid || !body.fullName?.trim() || !body.email?.includes("@")) {
      return NextResponse.json(
        { error: "callerDid, fullName (min 3 chars), and valid email are required" },
        { status: 400 }
      );
    }

    // Anti-Doxxing Gate #0: Block Disposable / Throwaway Temp-Mail Domains
    if (isDisposableEmailDomain(body.email)) {
      return NextResponse.json(
        {
          code: "ANTI_DOXXING_DISPOSABLE_EMAIL",
          error:
            "ANTI_DOXXING_DISPOSABLE_EMAIL: Disposable or temporary email domains cannot be used to unlock Deep Full-Name Dorking.",
        },
        { status: 403 }
      );
    }

    // Anti-Doxxing Gate #1: Name-to-Email Affinity Check
    if (!verifyNameEmailAffinity(body.fullName, body.email)) {
      return NextResponse.json(
        {
          code: "ANTI_DOXXING_NAME_MISMATCH",
          error:
            "ANTI_DOXXING_NAME_MISMATCH: Email address does not match the requested full name. Deep Full-Name Dorking requires an email containing your name (e.g. first/last name or personal domain) to block third-party stalking.",
        },
        { status: 403 }
      );
    }

    // Anti-Doxxing Gate #2: 1 Verified Subject Lock per DID
    const subjectDigest = hashSubjectForDid(body.callerDid, body.fullName);
    const lockedDigest = didSubjectLock.get(body.callerDid);
    if (lockedDigest && lockedDigest !== subjectDigest) {
      return NextResponse.json(
        {
          code: "ANTI_DOXXING_SUBJECT_LOCKED",
          error:
            "ANTI_DOXXING_SUBJECT_LOCKED: This T3 DID is already bound to another verified identity. Multi-target full-name dorking is blocked.",
        },
        { status: 403 }
      );
    }

    // Anti-Doxxing Gate #3: Hourly IP Rate-Limit on OTP Issuance (blocks mass stalking)
    if (body.action === "request_otp" && !checkOtpRateLimit(req, body.callerDid)) {
      return NextResponse.json(
        {
          code: "ANTI_DOXXING_RATE_LIMITED",
          error:
            "ANTI_DOXXING_RATE_LIMITED: Too many self-ownership OTP requests from this network. Please wait up to 1 hour before requesting another code.",
        },
        { status: 429 }
      );
    }

    if (body.action === "request_otp") {
      const otpCode = String(crypto.randomInt(100000, 999999));

      // Commit ONLY salted SHA-256 OTP hash inside T3 TEE enclave
      const enclaveRes = await enclaveIssueOtpChallenge({
        callerDid: body.callerDid,
        fullName: body.fullName,
        email: body.email,
        otpCode,
      });

      const gmailUser = process.env.GMAIL_USER?.trim();
      // Strip spaces from 16-char Google App Password ("abcd efgh ijkl mnop" -> "abcdefghijklmnop")
      const gmailAppPass = process.env.GMAIL_APP_PASSWORD?.replace(/\s+/g, "").trim();
      const resendKey = process.env.RESEND_API_KEY?.trim();

      if (!gmailUser && !gmailAppPass && !resendKey && process.env.NODE_ENV === "production") {
        return NextResponse.json(
          {
            error:
              "OTP delivery not configured: set GMAIL_USER + GMAIL_APP_PASSWORD (zero-DNS free Gmail SMTP) or RESEND_API_KEY.",
          },
          { status: 503 }
        );
      }

      const { subject, text, html } = buildOtpEmailContent(otpCode, body.callerDid);
      let emailDispatched = false;
      let deliveryMode: "gmail_live_email" | "resend_live_email" | "enclave_sandbox_channel" =
        "enclave_sandbox_channel";
      let lastMailError = "";

      // Option A (Recommended Free Zero-DNS): Gmail SMTP App Password
      if (gmailUser && gmailAppPass) {
        try {
          const transporter = nodemailer.createTransport({
            host: "smtp.gmail.com",
            port: 465,
            secure: true,
            auth: {
              user: gmailUser,
              pass: gmailAppPass,
            },
          });

          await transporter.sendMail({
            from: `"ZeroTrace T3 Enclave" <${gmailUser}>`,
            to: body.email.trim(),
            subject,
            text,
            html,
          });
          emailDispatched = true;
          deliveryMode = "gmail_live_email";
        } catch (e) {
          lastMailError = (e as Error).message;
        }
      }

      // Option B: Resend API (if custom domain is configured)
      if (!emailDispatched && resendKey) {
        const fromAddr =
          process.env.OTP_FROM_EMAIL?.trim() || "ZeroTrace Enclave <onboarding@resend.dev>";
        const emailRes = await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${resendKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            from: fromAddr,
            to: [body.email.trim()],
            subject,
            text,
            html,
          }),
          signal: AbortSignal.timeout(8000),
        });
        if (emailRes.ok) {
          emailDispatched = true;
          deliveryMode = "resend_live_email";
        } else {
          lastMailError = `Resend HTTP ${emailRes.status}: ${(await emailRes.text().catch(() => "")).slice(0, 120)}`;
        }
      }

      if (!emailDispatched && process.env.NODE_ENV === "production") {
        return NextResponse.json(
          {
            error: `Email OTP dispatch failed. Check GMAIL_USER / GMAIL_APP_PASSWORD (or RESEND_API_KEY). ${lastMailError}`,
          },
          { status: 502 }
        );
      }

      return NextResponse.json({
        status: "otp_committed_in_enclave",
        delivery_mode: deliveryMode,
        masked_target: body.email.replace(/^(..).*(@.*)$/, "$1***$2"),
        expires_at_secs: enclaveRes.expires_at_secs,
        live_t3n_connected: enclaveRes.live,
        // SECURITY: never reveal the OTP in production — doing so would let anyone "verify"
        // ownership of an arbitrary email and defeat the Anti-Doxxing mandate.
        ...(emailDispatched || process.env.NODE_ENV === "production"
          ? {}
          : {
              sandbox_otp_preview: otpCode,
              sandbox_note:
                "Set GMAIL_USER + GMAIL_APP_PASSWORD in .env.local for live inbox delivery; code shown via local enclave sandbox channel.",
            }),
      });
    }

    if (body.action === "verify_otp") {
      const verified = await enclaveVerifyOwnership({
        mode: "otp",
        callerDid: body.callerDid,
        fullName: body.fullName,
        email: body.email,
        otpCode: body.otpCode,
      });
      didSubjectLock.set(body.callerDid, subjectDigest);
      return NextResponse.json(verified);
    }

    return NextResponse.json({ error: "Unsupported ownership action" }, { status: 400 });
  } catch (err) {
    const message = (err as Error).message || "Self-ownership verification failed";
    const status = message.includes("OWNERSHIP_") ? 403 : 400;
    return NextResponse.json({ error: message }, { status });
  }
}
