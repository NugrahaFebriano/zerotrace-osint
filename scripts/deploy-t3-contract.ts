/**
 * Deploy & Provision Script for ZeroTrace on Terminal 3 Network (T3N Testnet / Production TEE)
 *
 * Usage:
 *   1. Set T3N_API_KEY in your terminal environment (or .env.local for local dev)
 *   2. Build WASM: npm run t3:build-wasm
 *   3. Deploy:     npm run t3:deploy
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  T3nClient,
  TenantClient,
  canonicalTenantName,
  createDefaultHandlers,
  createEthAuthInput,
  eth_get_address,
  formatTokens,
  getContractVersion,
  getNodeUrl,
  loadWasmComponent,
  metamask_sign,
  resolveTrustAnchor,
  setEnvironment,
  type Environment,
} from "@terminal3/t3n-sdk";

function loadEnvLocal() {
  for (const filename of [".env.local", ".env"]) {
    const p = path.resolve(process.cwd(), filename);
    if (!fs.existsSync(p)) continue;
    const lines = fs.readFileSync(p, "utf8").split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq === -1) continue;
      const key = trimmed.slice(0, eq).trim();
      const val = trimmed.slice(eq + 1).trim().replace(/^['"]|['"]$/g, "");
      if (!process.env[key]) process.env[key] = val;
    }
  }
}

async function main() {
  loadEnvLocal();

  const rawKey = process.env.T3N_API_KEY?.trim();
  if (!rawKey || rawKey.includes("YOUR_T3_REGISTERED")) {
    console.error(
      "ERROR: T3N_API_KEY is missing in environment.\n" +
        "Claim an instant account, ETH key & test credits at: https://www.terminal3.io/claim-page"
    );
    process.exit(1);
  }

  const privateKey = rawKey.startsWith("0x") ? rawKey : `0x${rawKey}`;
  const env = ((process.env.T3N_ENVIRONMENT || "testnet").trim() as Environment);
  const tail = (process.env.T3N_CONTRACT_TAIL || "zerotrace-enclave").trim();
  const version = (process.env.T3N_CONTRACT_VERSION || "0.1.2").trim();

  const candidates = [
    path.resolve(
      process.cwd(),
      "contracts/zerotrace-enclave/target/wasm32-wasip2/release/zerotrace_enclave.wasm"
    ),
    path.resolve(
      process.cwd(),
      "contracts/zerotrace-enclave/artifacts/zerotrace_enclave.wasm"
    ),
  ];
  const wasmPath = candidates.find((p) => fs.existsSync(p)) || candidates[0];
  if (!fs.existsSync(wasmPath)) {
    console.error(`ERROR: Compiled WASM not found at ${wasmPath}. Run 'npm run t3:build-wasm' first.`);
    process.exit(1);
  }

  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmSha256 = crypto.createHash("sha256").update(wasmBytes).digest("hex");

  console.log(`[ZeroTrace T3N Deploy] Environment: ${env}`);
  console.log(`[ZeroTrace T3N Deploy] WASM Artifact: ${wasmBytes.length} bytes (sha256: ${wasmSha256})`);

  setEnvironment(env);
  const baseUrl = process.env.T3N_NODE_URL?.trim() || getNodeUrl();
  const trustAnchor = await resolveTrustAnchor(env, { baseUrl });
  const wasmComponent = await loadWasmComponent();
  const address = eth_get_address(privateKey);

  const t3n = new T3nClient({
    baseUrl,
    trustAnchor,
    wasmComponent,
    handlers: {
      ...createDefaultHandlers(baseUrl, trustAnchor),
      EthSign: metamask_sign(address, undefined, privateKey),
    },
  });

  console.log(`[ZeroTrace T3N Deploy] Performing attested ML-KEM handshake with ${baseUrl}...`);
  await t3n.handshake();
  const didObj = await t3n.authenticate(createEthAuthInput(address));
  const tenantDid = didObj.value;
  console.log(`[ZeroTrace T3N Deploy] Connected as: ${tenantDid} (wallet: ${address})`);

  try {
    const balance = await t3n.getBalance();
    console.log(`[ZeroTrace T3N Deploy] T3N Credit Balance: ${formatTokens(balance.available)} T3`);
  } catch (err) {
    console.warn(`[ZeroTrace T3N Deploy] Balance check warning:`, (err as Error).message);
  }

  const tenant = new TenantClient({
    environment: env,
    t3n,
    baseUrl,
    endpoint: baseUrl,
    tenantDid,
  });

  // Ensure tenant namespace is admitted on testnet
  try {
    await tenant.tenant.me();
  } catch {
    console.log(`[ZeroTrace T3N Deploy] Claiming developer tenant namespace...`);
    try {
      await tenant.tenant.claim();
    } catch {
      try {
        await t3n.submitUserInput({
          profile: { first_name: "ZeroTrace", last_name: "Operator", country_of_residence: "SG" },
          becomeDevTenant: true,
        });
      } catch {
        // ignore if already admitted
      }
    }
  }

  const contractName = canonicalTenantName(tenantDid, tail);
  let contractId: number | undefined;

  console.log(`[ZeroTrace T3N Deploy] Registering WASM contract ${contractName}@${version}...`);
  try {
    const reg = await tenant.contracts.register({
      tail,
      version,
      wasm: new Uint8Array(wasmBytes),
      source_hash: wasmSha256,
    });
    contractId = reg.contract_id;
    console.log(`[ZeroTrace T3N Deploy] Registered ${reg.name} -> CONTRACT_ID=${contractId}`);
  } catch (err) {
    const msg = String((err as Error).message);
    if (!/not higher than current version|already/i.test(msg)) throw err;
    console.log(`[ZeroTrace T3N Deploy] ${contractName}@${version} is already registered.`);
  }

  // Publish contract descriptor for T3N discovery & MCP funnel
  try {
    await tenant.contracts.setDescriptor({
      tail,
      version,
      descriptor: {
        summary:
          "ZeroTrace Confidential Self-OSINT & Defensive Dorking Enclave: Anti-Doxxing Self-Ownership Gate, PII Redaction, Zero-Exposure Identity Graph, and Merkle Claims Attestation",
        tags: ["osint", "cybersecurity", "privacy", "anti-doxxing", "pii-redaction", "tee"],
        functions: [
          {
            name: "verify-ownership",
            summary: "Validates self-ownership OTP proof in WASM enclave and purges raw token",
            mutates: true,
          },
          {
            name: "scrub-and-score",
            summary: "Enforces anti-doxxing gate, scrubs PII, scores multi-vector OSINT exposure, and commits 32-byte Merkle claims digest",
            mutates: true,
          },
          {
            name: "manage-watchdog",
            summary: "Manages self-owned encrypted Continuous Watchdog and remediation checklist state in tenant.maps",
            mutates: true,
          },
          {
            name: "get-public-metrics",
            summary: "Returns 0%-PII aggregate adoption & execution metrics",
            mutates: false,
          },
        ],
      },
    });
  } catch (err) {
    console.warn(`[ZeroTrace T3N Deploy] Descriptor note:`, (err as Error).message);
  }

  // Provision private hardware-encrypted tenant.maps scoped strictly to this contract_id
  if (contractId !== undefined) {
    const acl = {
      writers: { only: [contractId] },
      readers: { only: [contractId] },
    };
    const mapTails = [
      "zerotrace_grants",
      "zerotrace_challenges",
      "zerotrace_watchdog",
      "zerotrace_metrics",
    ];

    for (const mapTail of mapTails) {
      try {
        await tenant.maps.create({
          tail: mapTail,
          visibility: "private",
          ...acl,
        });
        console.log(
          `[ZeroTrace T3N Deploy] Created encrypted map ${canonicalTenantName(tenantDid, mapTail)} (ACL: contract_id=${contractId})`
        );
      } catch (err) {
        if (!/already.?exists/i.test(String((err as Error).message))) throw err;
        await tenant.maps.update(mapTail, acl);
        console.log(
          `[ZeroTrace T3N Deploy] Updated existing map ${canonicalTenantName(tenantDid, mapTail)} -> contract_id=${contractId}`
        );
      }
    }
  }

  // Live write + Merkle claims digest invocation smoke-check inside T3N hardware TEE!
  const resolvedVersion = await getContractVersion(baseUrl, contractName);
  const liveWriteCheck = await t3n.executeAndDecode({
    contract_id: contractName,
    contract_version: resolvedVersion,
    function_name: "scrub-and-score",
    input: {
      full_name_dorking_enabled: false,
      completed_remediation_ids: [],
      raw_findings: [],
    },
  });
  console.log(`[ZeroTrace T3N Deploy] Live Enclave Write & Merkle Digest Verified:`, JSON.stringify(liveWriteCheck));
  console.log(`\n✅ ZeroTrace TEE Enclave is LIVE on Terminal 3 (${env})!`);
}

main().catch((err) => {
  console.error("[ZeroTrace T3N Deploy Failed]:", err);
  process.exit(1);
});
