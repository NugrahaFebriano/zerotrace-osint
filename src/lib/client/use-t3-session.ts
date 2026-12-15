"use client";

import { useCallback, useEffect, useState } from "react";
import { Wallet } from "ethers";

const STORAGE_KEY = "zerotrace.t3.identity.v1";

export interface T3Capabilities {
  liveT3OperatorConfigured: boolean;
  wasmCompiled: boolean;
  wasmSha256: string;
  dorkingProvider: "serper" | "brave" | "unconfigured";
  aiProvider: "llm" | "gemini" | "enclave_heuristic";
  emailOtpDelivery: "gmail_live_email" | "resend_live_email" | "enclave_sandbox_preview";
  telegramBotConfigured: boolean;
}

export interface T3SessionState {
  userDid: string;
  walletAddress: string;
  liveT3Authenticated: boolean;
  environment: string;
  capabilities: T3Capabilities;
}

/**
 * Each browser holds its own secp256k1 identity key (localStorage), which
 * authenticates against T3N to mint/resolve a unique `did:t3n:<40-hex>`.
 * Every visitor = one Unique DID on Terminal 3 Network.
 */
export function useT3Session() {
  const [session, setSession] = useState<T3SessionState | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const connect = useCallback(async (forceNew = false) => {
    setLoading(true);
    setError(null);
    try {
      let pk = forceNew ? null : localStorage.getItem(STORAGE_KEY);
      if (!pk) {
        pk = Wallet.createRandom().privateKey;
        localStorage.setItem(STORAGE_KEY, pk);
      }
      const res = await fetch("/api/t3/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ephemeralPrivateKey: pk }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || "T3 session failed");
      setSession(json as T3SessionState);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void connect();
  }, [connect]);

  const rotate = useCallback(() => connect(true), [connect]);

  return { session, loading, error, reconnect: connect, rotate };
}

export async function sha1HexUpper(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}
