import { NextResponse } from "next/server";
import { enclaveGetPublicMetrics } from "@/lib/t3/t3n-service";
import { incrementSocialShareMetric } from "@/lib/t3/enclave-engine";

export const dynamic = "force-dynamic";

export async function GET() {
  try {
    const metrics = await enclaveGetPublicMetrics();
    return NextResponse.json(metrics);
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}

export async function POST() {
  incrementSocialShareMetric();
  return NextResponse.json({ ok: true });
}
