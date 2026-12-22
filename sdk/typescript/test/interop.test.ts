import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcessByStdio } from "node:child_process";
import { createDecipheriv, scryptSync } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { Readable } from "node:stream";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  A2aError,
  buildSignedRequestEnvelope,
  callViaRelay,
  createLocalIdentity,
  decodeAndVerifyRemoteResponse,
  exportPeerBundle,
  importPeerBundle,
  jcsBytes,
  parseStrictIjson,
  sendEnvelope,
  signRecordExcluding,
  validateGatewayUrl,
  type Envelope,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../../..");

function resolveA2aNodeBin(): string {
  const fromEnv = process.env.A2A_NODE_BIN;
  if (fromEnv && existsSync(fromEnv)) {
    return fromEnv;
  }
  const candidates = [
    path.join(repoRoot, "target/debug/a2a-node"),
    path.join(repoRoot, "target/debug/a2a-node.exe"),
    path.join(repoRoot, "target/aarch64-unknown-linux-musl/debug/a2a-node"),
    path.join(repoRoot, "target/x86_64-unknown-linux-gnu/debug/a2a-node"),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `a2a-node binary not found (checked A2A_NODE_BIN and target/*/debug/a2a-node); run \`cargo build -p a2a-node\` first`,
  );
}

function runA2aNode(bin: string, stateDir: string, args: string[]): unknown {
  const stdout = execFileSync(bin, ["--state-dir", stateDir, ...args], {
    encoding: "utf8",
  });
  return JSON.parse(stdout);
}

async function spawnReady(
  bin: string,
  args: string[],
  cwd?: string,
): Promise<{
  child: ChildProcessByStdio<null, Readable, Readable>;
  ready: Record<string, unknown>;
}> {
  const child = spawn(bin, args, {
    cwd,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderrBuf = "";
  child.stderr.on("data", (chunk) => {
    stderrBuf += chunk.toString();
  });

  const ready = await new Promise<Record<string, unknown>>((resolve, reject) => {
    const rl = createInterface({ input: child.stdout });
    const failAndKill = (err: Error) => {
      clearTimeout(timer);
      rl.close();
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore if already exited
      }
      reject(err);
    };
    const timer = setTimeout(() => {
      failAndKill(
        new Error(`timed out waiting for ready line from ${args.join(" ")}: ${stderrBuf}`),
      );
    }, 10_000);
    rl.once("line", (line) => {
      clearTimeout(timer);
      rl.close();
      try {
        resolve(JSON.parse(line) as Record<string, unknown>);
      } catch (err) {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore if already exited
        }
        reject(err);
      }
    });
    child.once("exit", (code) => {
      failAndKill(new Error(`${args.join(" ")} exited early (${code}): ${stderrBuf}`));
    });
  });

  return { child, ready };
}

interface RustKeyMaterial {
  orgId: string;
  networkId: string;
  orgSeed: Buffer;
}

function loadRustOrgKey(stateDir: string, passphrase: string): RustKeyMaterial {
  const config = JSON.parse(readFileSync(path.join(stateDir, "config.json"), "utf8")) as {
    org_id: string;
    network_id: string;
  };
  const envelope = JSON.parse(
    readFileSync(path.join(stateDir, "keys/keystore.json"), "utf8"),
  ) as {
    version: number;
    backend: string;
    kdf: string;
    log_n: number;
    r: number;
    p: number;
    salt: string;
    nonce: string;
    ciphertext: string;
  };
  assert.equal(envelope.version, 1);
  assert.equal(envelope.kdf, "scrypt");
  const key = scryptSync(passphrase, Buffer.from(envelope.salt, "base64"), 32, {
    N: 1 << envelope.log_n,
    r: envelope.r,
    p: envelope.p,
    maxmem: 256 * 1024 * 1024,
  });
  const ciphertext = Buffer.from(envelope.ciphertext, "base64");
  const authTag = ciphertext.subarray(ciphertext.length - 16);
  const encrypted = ciphertext.subarray(0, ciphertext.length - 16);
  const decipher = createDecipheriv(
    "chacha20-poly1305",
    key,
    Buffer.from(envelope.nonce, "base64"),
    { authTagLength: 16 },
  );
  decipher.setAAD(
    Buffer.from(
      `a2a-keystore/v1/${envelope.backend}|org=${config.org_id}|network=${config.network_id}`,
    ),
  );
  decipher.setAuthTag(authTag);
  const plaintext = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  assert.equal(plaintext.length, 128);
  return {
    orgId: config.org_id,
    networkId: config.network_id,
    orgSeed: Buffer.from(plaintext.subarray(0, 32)),
  };
}

async function startTestOracle(
  orgKeys: Map<string, { seed: Uint8Array; keyId: string }>,
): Promise<{ server: Server; url: string }> {
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      try {
        const query = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
          network_id: string;
          issuer_org_id: string;
          subject_id: string;
          subject_type: "principal" | "organization" | "capability";
          challenge: string;
        };
        const key = orgKeys.get(query.issuer_org_id);
        if (!key) {
          const payload = JSON.stringify({ error: "unknown issuer" });
          response.writeHead(404, {
            "content-type": "application/json",
            "content-length": Buffer.byteLength(payload),
          });
          response.end(payload);
          return;
        }
        const nowSeconds = Math.floor(Date.now() / 1000);
        const iso = (seconds: number) => new Date(seconds * 1000).toISOString().replace(".000Z", "Z");
        const proof: Record<string, unknown> = {
          record_type: "RevocationProof",
          proof_id: `proof-${query.issuer_org_id}-${query.subject_type}-${query.subject_id}`,
          network_id: query.network_id,
          issuer_org_id: query.issuer_org_id,
          subject_type: query.subject_type,
          subject_id: query.subject_id,
          status: "active",
          revocation_epoch: 1,
          as_of: iso(nowSeconds - 3600),
          expires_at: iso(nowSeconds + 3600),
          nonce: query.challenge,
          signature: { key_id: key.keyId, algorithm: "Ed25519", value: "" },
        };
        proof.signature = signRecordExcluding(proof, ["signature"], key.seed, key.keyId);
        const payload = JSON.stringify(proof);
        response.writeHead(200, {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(payload),
        });
        response.end(payload);
      } catch (error) {
        const payload = JSON.stringify({ error: String(error) });
        response.writeHead(500, {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(payload),
        });
        response.end(payload);
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("oracle server did not bind to a TCP port");
  }
  return { server, url: `http://127.0.0.1:${address.port}/revocation/query` };
}

test("TS SDK <-> Rust a2a-node blind relay E2E interop (positive + tampered AAD/sig + B/C fail-closed)", async () => {
  const bin = resolveA2aNodeBin();
  const passphrase = "ts-interop-test-passphrase";
  const previousPassphrase = process.env.A2A_KEY_PASSPHRASE;
  process.env.A2A_KEY_PASSPHRASE = passphrase;
  let oracle: { server: Server; url: string } | undefined;
  const workDir = mkdtempSync(path.join(tmpdir(), "a2a-ts-interop-"));
  const rustDir = path.join(workDir, "rust-org-b");
  const relayWorkDir = path.join(workDir, "relay-empty");
  const relayStateDir = path.join(workDir, "relay-state");

  const children: ChildProcessByStdio<null, Readable, Readable>[] = [];
  try {
    // 1. Initialize Rust Org B and export its public peer bundle.
    runA2aNode(bin, rustDir, [
      "init",
      "--org",
      "org-b",
      "--principal",
      "bob",
      "--harness",
      "harness-b",
    ]);
    const rustPeerPath = path.join(workDir, "rust-peer-b.json");
    runA2aNode(bin, rustDir, ["peer", "export", "--out", rustPeerPath]);
    const rustPeerJson = readFileSync(rustPeerPath, "utf8");
    const peerB = importPeerBundle(rustPeerJson);
    assert.equal(peerB.bundle.org_id, "org-b");

    // 2. Create TS Org A identity, export public peer bundle (no private keys), and import into Rust Org B.
    const tsIdentity = createLocalIdentity(
      "org-ts",
      "alice-ts",
      "harness-ts",
      undefined,
      peerB.bundle.network_id,
    );
    const tsPeerBundle = exportPeerBundle(tsIdentity);
    const tsPeerJson = JSON.stringify(tsPeerBundle, null, 2);
    for (const privHex of [
      Buffer.from(tsIdentity.orgPrivateKey).toString("hex"),
      Buffer.from(tsIdentity.humanPrivateKey).toString("hex"),
      Buffer.from(tsIdentity.instancePrivateKey).toString("hex"),
      Buffer.from(tsIdentity.encryptionPrivateKey).toString("hex"),
    ]) {
      assert(!tsPeerJson.includes(privHex), "TS peer export leaked a private key");
    }
    const tsPeerPath = path.join(workDir, "ts-peer-a.json");
    writeFileSync(tsPeerPath, tsPeerJson);
    const imported = runA2aNode(bin, rustDir, ["peer", "import", "--file", tsPeerPath]) as {
      imported_org: string;
    };
    assert.equal(imported.imported_org, "org-ts");

    // 3. Start Rust blind relay, local revocation oracle, and Rust outbound `serve`.
    const rustOrgKey = loadRustOrgKey(rustDir, passphrase);
    assert.equal(rustOrgKey.networkId, peerB.bundle.network_id);
    const oracleKeys = new Map<string, { seed: Uint8Array; keyId: string }>([
      [rustOrgKey.orgId, { seed: rustOrgKey.orgSeed, keyId: "org-b-root" }],
      [tsIdentity.orgId, { seed: tsIdentity.orgPrivateKey, keyId: tsIdentity.orgKeyId }],
    ]);
    oracle = await startTestOracle(oracleKeys);
    execFileSync("mkdir", ["-p", relayWorkDir, relayStateDir]);
    const relay = await spawnReady(
      bin,
      ["--state-dir", relayStateDir, "relay", "--listen", "127.0.0.1:0"],
      relayWorkDir,
    );
    children.push(relay.child);
    assert.equal(relay.ready.status, "listening");
    const wsUrl = relay.ready.ws_url as string;

    const serve = await spawnReady(bin, [
      "--state-dir",
      rustDir,
      "serve",
      "--relay",
      wsUrl,
      "--revocation-oracle",
      oracle.url,
      "--allow-insecure-loopback",
    ]);
    children.push(serve.child);
    assert.equal(serve.ready.status, "connected");
    assert.equal(serve.ready.org_id, "org-b");

    // 4. Positive E2E: TS -> Blind Relay (ciphertext only) -> Rust LightweightGateway -> signed TaskReceipt -> TS verify.
    const positive = await callViaRelay({
      identity: tsIdentity,
      peer: peerB,
      relayUrl: wsUrl,
      capability: "cap-org-b-harness-b",
      operation: "resource.read",
      resource: "a2a://org-b.local",
      parameters: { secret: "ts-to-rust-hpke-ciphertext" },
      allowInsecureLoopback: true,
    });
    const wireText = Buffer.from(positive.requestWire).toString("utf8");
    assert(!wireText.includes("ts-to-rust-hpke-ciphertext"), "wire leaked plaintext");
    assert(!wireText.includes("resource.read"), "wire leaked operation plaintext");
    assert.equal(positive.receipt.task_state, "succeeded");
    assert.equal(positive.receipt.actor.org_id, "org-ts");
    assert.equal(positive.receipt.signature.key_id, "org-b-root");
    assert.deepEqual(positive.result, {
      status: "ok",
      capability: "cap-org-b-harness-b",
      operation: "resource.read",
      resource: "a2a://org-b.local",
      parameters: { secret: "ts-to-rust-hpke-ciphertext" },
    });

    const auditAfterPositive = runA2aNode(bin, rustDir, ["audit", "--verify"]) as {
      verified: boolean;
      events: number;
    };
    assert.equal(auditAfterPositive.verified, true);
    assert.equal(auditAfterPositive.events, 2);

    // 5. Negative: TS client refuses B/C operations fail-closed before touching network.
    await assert.rejects(
      () =>
        callViaRelay({
          identity: tsIdentity,
          peer: peerB,
          relayUrl: wsUrl,
          capability: "cap-org-b-harness-b",
          operation: "resource.commit",
          resource: "a2a://org-b.local",
          allowInsecureLoopback: true,
        }),
      (err: unknown) => err instanceof A2aError && err.code === "POLICY_RISK_ESCALATION_DENIED",
    );

    // 6. Negative (server-side): crafted B/C request sent directly over the relay is refused by Rust with 0 audit writes.
    const craftedBc = buildSignedRequestEnvelope({
      identity: tsIdentity,
      peer: peerB,
      operation: "resource.commit",
      resource: "a2a://org-b.local",
      parameters: { dangerous: true },
    });
    const bcResponseWire = await sendEnvelope(wsUrl, craftedBc.wire, {
      allowInsecureLoopback: true,
    });
    assert.throws(
      () =>
        decodeAndVerifyRemoteResponse({
          identity: tsIdentity,
          peer: peerB,
          expectedTaskId: craftedBc.taskId,
          responseWire: bcResponseWire,
        }),
      (err: unknown) => err instanceof A2aError && err.code === "POLICY_RISK_ESCALATION_DENIED",
    );

    // 7. Negative: tampered AAD hash (even if re-signed by TS) is rejected by Rust HPKE open.
    const aadTamperBase = buildSignedRequestEnvelope({
      identity: tsIdentity,
      peer: peerB,
      operation: "resource.read",
      resource: "a2a://org-b.local",
      parameters: { probe: "aad-tamper" },
    });
    const tamperedEnv: Envelope = structuredClone(aadTamperBase.envelope);
    tamperedEnv.payload.encryption.aad_hash = "sha256:tampered";
    tamperedEnv.signature = signRecordExcluding(
      tamperedEnv as unknown as Record<string, unknown>,
      ["signature"],
      tsIdentity.instancePrivateKey,
      tsIdentity.instanceKeyId,
    );
    const aadResponseWire = await sendEnvelope(wsUrl, jcsBytes(tamperedEnv), {
      allowInsecureLoopback: true,
    });
    assert.throws(
      () =>
        decodeAndVerifyRemoteResponse({
          identity: tsIdentity,
          peer: peerB,
          expectedTaskId: aadTamperBase.taskId,
          responseWire: aadResponseWire,
        }),
      (err: unknown) => err instanceof A2aError && err.message.includes("EnvPayloadInvalid"),
    );

    // 8. Negative: invalid Ed25519 signature on envelope is rejected by Rust.
    const sigTamperBase = buildSignedRequestEnvelope({
      identity: tsIdentity,
      peer: peerB,
      operation: "resource.read",
      resource: "a2a://org-b.local",
      parameters: { probe: "sig-tamper" },
    });
    const badSigEnv: Envelope = parseStrictIjson(sigTamperBase.wire) as unknown as Envelope;
    badSigEnv.recipient.instance_id = "tampered-instance";
    const badSigResponseWire = await sendEnvelope(wsUrl, jcsBytes(badSigEnv), {
      allowInsecureLoopback: true,
    });
    assert.throws(
      () =>
        decodeAndVerifyRemoteResponse({
          identity: tsIdentity,
          peer: peerB,
          expectedTaskId: sigTamperBase.taskId,
          responseWire: badSigResponseWire,
        }),
      (err: unknown) => err instanceof A2aError && err.message.includes("EnvInvalidSignature"),
    );

    // Rust audit log must remain strictly at 2 events (zero writes from any rejected request).
    const auditFinal = runA2aNode(bin, rustDir, ["audit", "--verify"]) as {
      verified: boolean;
      events: number;
    };
    assert.equal(auditFinal.verified, true);
    assert.equal(auditFinal.events, 2);
  } finally {
    for (const child of children) {
      child.kill("SIGKILL");
    }
    if (oracle) {
      await new Promise<void>((resolve) => oracle!.server.close(() => resolve()));
    }
    if (previousPassphrase === undefined) {
      delete process.env.A2A_KEY_PASSPHRASE;
    } else {
      process.env.A2A_KEY_PASSPHRASE = previousPassphrase;
    }
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("TS client enforces wss:// by default and restricts ws:// to IP loopback literals", () => {
  assert.doesNotThrow(() => validateGatewayUrl("wss://relay.example.com/ws"));
  assert.throws(() => validateGatewayUrl("ws://127.0.0.1:9000"), A2aError);
  assert.doesNotThrow(() =>
    validateGatewayUrl("ws://127.0.0.1:9000", { allowInsecureLoopback: true }),
  );
  assert.doesNotThrow(() =>
    validateGatewayUrl("ws://[::1]:9000", { allowInsecureLoopback: true }),
  );
  assert.throws(
    () => validateGatewayUrl("ws://localhost:9000", { allowInsecureLoopback: true }),
    A2aError,
  );
  assert.throws(
    () => validateGatewayUrl("ws://example.com:9000", { allowInsecureLoopback: true }),
    A2aError,
  );
});
