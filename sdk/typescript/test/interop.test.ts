import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcessByStdio } from "node:child_process";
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
    path.join(repoRoot, "target/aarch64-unknown-linux-musl/debug/a2a-node"),
    path.join(repoRoot, "target/x86_64-unknown-linux-gnu/debug/a2a-node"),
    path.join(repoRoot, "target/debug/a2a-node"),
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

test("TS SDK <-> Rust a2a-node blind relay E2E interop (positive + tampered AAD/sig + B/C fail-closed)", async () => {
  const bin = resolveA2aNodeBin();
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
    const tsIdentity = createLocalIdentity("org-ts", "alice-ts", "harness-ts");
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

    // 3. Start Rust blind relay and Rust outbound `serve`.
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
