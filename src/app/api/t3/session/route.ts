import { NextResponse } from "next/server";
import {
  authenticateEndUserUniqueDid,
  hasConfiguredT3ApiKey,
} from "@/lib/t3/t3n-service";
import { inspectCompiledWasmArtifact } from "@/lib/t3/enclave-engine";

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as {
      ephemeralPrivateKey?: string;
      walletAddress?: string;
    };

    const session = await authenticateEndUserUniqueDid({
      ephemeralPrivateKey: body.ephemeralPrivateKey,
      walletAddress: body.walletAddress,
    });

    const wasm = inspectCompiledWasmArtifact();

    return NextResponse.json({
      ...session,
      capabilities: {
        liveT3OperatorConfigured: hasConfiguredT3ApiKey(),
        wasmCompiled: wasm.exists,
        wasmSha256: wasm.sha256,
        dorkingProvider: process.env.SERPER_API_KEY?.trim()
          ? "serper"
          : process.env.BRAVE_SEARCH_API_KEY?.trim()
            ? "brave"
            : "unconfigured",
        aiProvider: process.env.LLM_API_KEY?.trim()
          ? "llm"
          : process.env.GEMINI_API_KEY?.trim()
            ? "gemini"
            : "enclave_heuristic",
        emailOtpDelivery:
          process.env.GMAIL_USER?.trim() && process.env.GMAIL_APP_PASSWORD?.trim()
            ? "gmail_live_email"
            : process.env.RESEND_API_KEY?.trim()
              ? "resend_live_email"
              : "enclave_sandbox_preview",
        telegramBotConfigured: Boolean(process.env.TELEGRAM_BOT_TOKEN?.trim()),
      },
    });
  } catch (err) {
    return NextResponse.json(
      { error: (err as Error).message || "Failed to initialize T3 DID session" },
      { status: 400 }
    );
  }
}
