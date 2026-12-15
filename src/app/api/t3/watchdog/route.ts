import { NextResponse } from "next/server";
import { enclaveManageWatchdog } from "@/lib/t3/t3n-service";
import { sha256Hex } from "@/lib/t3/enclave-engine";

export async function GET(req: Request) {
  try {
    const { searchParams } = new URL(req.url);
    const callerDid = searchParams.get("callerDid")?.trim();
    if (!callerDid) {
      return NextResponse.json({ error: "callerDid query param required" }, { status: 400 });
    }

    const res = await enclaveManageWatchdog(callerDid, { type: "get" });
    return NextResponse.json(res);
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as {
      callerDid: string;
      enabled: boolean;
      intervalHours: number;
      alertThreshold: number;
      telegramChatId?: string;
      selectorsSummary?: string;
      completedRemediationIds?: string[];
      lastExposureScore?: number;
      sendTelegramTestPing?: boolean;
    };

    if (!body.callerDid?.trim()) {
      return NextResponse.json({ error: "callerDid is required" }, { status: 400 });
    }

    const selectorsCommitmentHash = sha256Hex(
      `WATCHDOG_SELECTORS|${body.callerDid}|${body.selectorsSummary || "self"}`
    );

    const saved = await enclaveManageWatchdog(body.callerDid, {
      type: "upsert",
      enabled: Boolean(body.enabled),
      interval_hours: Number(body.intervalHours || 24),
      alert_threshold: Number(body.alertThreshold ?? 35),
      telegram_chat_id: body.telegramChatId?.trim() || undefined,
      selectors_commitment_hash: selectorsCommitmentHash,
      completed_remediation_ids: body.completedRemediationIds || [],
      last_exposure_score: Number(body.lastExposureScore ?? 0),
    });

    let telegramDispatched = false;
    let telegramNote: string | undefined;

    if (body.sendTelegramTestPing && body.telegramChatId?.trim()) {
      const botToken = process.env.TELEGRAM_BOT_TOKEN?.trim();
      if (botToken) {
        const tgRes = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: body.telegramChatId.trim(),
            parse_mode: "Markdown",
            text:
              `🛡️ *ZeroTrace T3 TEE Watchdog Armed*\n` +
              `• Vault Map: \`${saved.map_namespace}\`\n` +
              `• Cadence: Every ${body.intervalHours || 24}h\n` +
              `• Alert Threshold: Score ≥ ${body.alertThreshold ?? 35}/100\n` +
              `• Last Anonymized Score: *${body.lastExposureScore ?? 0}/100*\n` +
              `_0% PII stored or transmitted outside @terminal3io TEE._`,
          }),
          signal: AbortSignal.timeout(7000),
        });
        telegramDispatched = tgRes.ok;
        telegramNote = tgRes.ok
          ? "Live encrypted status ping delivered to Telegram."
          : `Telegram API returned HTTP ${tgRes.status}. Verify chat_id & bot start.`;
      } else {
        telegramNote =
          "Watchdog saved in T3 encrypted map. Add TELEGRAM_BOT_TOKEN in .env.local to send live Telegram pings.";
      }
    }

    return NextResponse.json({
      ...saved,
      telegram_dispatched: telegramDispatched,
      telegram_note: telegramNote,
    });
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}

export async function DELETE(req: Request) {
  try {
    const { searchParams } = new URL(req.url);
    const callerDid = searchParams.get("callerDid")?.trim();
    if (!callerDid) {
      return NextResponse.json({ error: "callerDid required" }, { status: 400 });
    }
    const res = await enclaveManageWatchdog(callerDid, { type: "delete" });
    return NextResponse.json(res);
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}
