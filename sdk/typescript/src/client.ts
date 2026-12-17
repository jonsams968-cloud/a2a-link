import { randomUUID } from "node:crypto";
import { ed25519SignBytes, hexEncode, signRecordExcluding } from "./crypto.js";
import { operationDigest } from "./digest.js";
import {
  decodeEnvelope,
  encodeEnvelope,
  openEnvelope,
  sealAndSignEnvelope,
  verifyTaskReceipt,
} from "./envelope.js";
import { A2aError } from "./errors.js";
import { parseStrictIjson, type JsonValue } from "./json.js";
import { identityChainOf, type LocalNodeIdentity, type VerifiedPeer } from "./peer.js";
import {
  SPEC_VERSION,
  type Action,
  type CapabilityCard,
  type CapabilityGrant,
  type DecisionRequest,
  type EndpointRef,
  type Envelope,
  type NormalizedConstraints,
  type OperationDigestInput,
  type TaskReceipt,
  type TraceBudget,
} from "./types.js";

export const CALLER_GRANT_EXTENSION = "a2a-l0-caller-grant/v1";
export const RELAY_REGISTER_DOMAIN = "a2a-relay-register-v1";

export function relayRegisterMessage(orgId: string, nonce: string): string {
  return `${RELAY_REGISTER_DOMAIN}\n${orgId}\n${nonce}\n`;
}

export function buildRelayRegistrationProof(
  identity: LocalNodeIdentity,
  nonce: string,
): {
  type: "register-proof";
  org_id: string;
  nonce: string;
  key_id: string;
  org_public_key: string;
  signature: string;
} {
  const message = new TextEncoder().encode(relayRegisterMessage(identity.orgId, nonce));
  const signature = ed25519SignBytes(identity.orgPrivateKey, message);
  return {
    type: "register-proof",
    org_id: identity.orgId,
    nonce,
    key_id: identity.orgKeyId,
    org_public_key: hexEncode(identity.orgPublicKey),
    signature: Buffer.from(signature).toString("base64url"),
  };
}

export interface RelayClientOptions {
  allowInsecureLoopback?: boolean;
}

export interface RemoteCallParams {
  identity: LocalNodeIdentity;
  peer: VerifiedPeer;
  relayUrl: string;
  capability: string;
  operation?: Action | string;
  resource: string;
  parameters?: { [key: string]: JsonValue };
  allowInsecureLoopback?: boolean;
  nowIso?: string;
}

export interface RemoteCallResult {
  taskId: string;
  traceId: string;
  receipt: TaskReceipt;
  result: JsonValue;
  requestWire: Uint8Array;
  responseWire: Uint8Array;
}

function isIpLoopbackHost(hostname: string): boolean {
  // Node URL strips brackets on IPv6 hostnames in `url.hostname` (`::1`).
  const bare = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
  if (bare === "::1") {
    return true;
  }
  const octets = bare.split(".");
  if (octets.length !== 4) {
    return false;
  }
  const nums = octets.map((part) => (/^\d+$/.test(part) ? Number(part) : -1));
  return (
    nums[0] === 127 &&
    nums.every((n) => n >= 0 && n <= 255)
  );
}

export function validateGatewayUrl(value: string, options: RelayClientOptions = {}): void {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch (err) {
    throw new A2aError("ENV_PAYLOAD_INVALID", `invalid relay URL: ${(err as Error).message}`);
  }
  if (parsed.protocol === "wss:") {
    return;
  }
  if (
    options.allowInsecureLoopback === true &&
    parsed.protocol === "ws:" &&
    isIpLoopbackHost(parsed.hostname)
  ) {
    return;
  }
  throw new A2aError(
    "ENV_PAYLOAD_INVALID",
    "gateway must use wss:// (ws:// is limited to explicit IP loopback testing)",
  );
}

export async function sendEnvelope(
  relayUrl: string,
  wire: Uint8Array,
  options: RelayClientOptions = {},
): Promise<Uint8Array> {
  validateGatewayUrl(relayUrl, options);

  return await new Promise<Uint8Array>((resolve, reject) => {
    const ws = new WebSocket(relayUrl);
    ws.binaryType = "arraybuffer";
    let settled = false;

    const finishError = (err: Error) => {
      if (settled) {
        return;
      }
      settled = true;
      try {
        ws.close();
      } catch {
        // ignore close error
      }
      reject(err);
    };

    ws.addEventListener("open", () => {
      try {
        ws.send(Uint8Array.from(wire));
      } catch (err) {
        finishError(err as Error);
      }
    });

    ws.addEventListener("message", (event) => {
      if (settled) {
        return;
      }
      settled = true;
      let bytes: Uint8Array;
      if (event.data instanceof ArrayBuffer) {
        bytes = new Uint8Array(event.data);
      } else if (typeof event.data === "string") {
        bytes = new TextEncoder().encode(event.data);
      } else {
        ws.close();
        reject(new A2aError("ENV_PAYLOAD_INVALID", "unexpected WebSocket payload type"));
        return;
      }
      ws.close();
      resolve(bytes);
    });

    ws.addEventListener("error", () => {
      finishError(new A2aError("ENV_PAYLOAD_INVALID", `WebSocket error connecting to ${relayUrl}`));
    });

    ws.addEventListener("close", (event) => {
      if (!settled) {
        finishError(
          new A2aError(
            "ENV_PAYLOAD_INVALID",
            `relay closed connection before response (code=${event.code})`,
          ),
        );
      }
    });
  });
}

function offsetIso(nowIso: string, deltaSeconds: number): string {
  const ms = Date.parse(nowIso);
  if (Number.isNaN(ms)) {
    throw new A2aError("ENV_PAYLOAD_INVALID", `invalid timestamp: ${nowIso}`);
  }
  return new Date(ms + deltaSeconds * 1000).toISOString().replace(".000Z", "Z");
}

function findCapabilityCard(peer: VerifiedPeer, capability: string): CapabilityCard {
  const card = peer.bundle.cards.find((c) => c.card_id === capability);
  if (!card) {
    throw new A2aError(
      "POLICY_RISK_ESCALATION_DENIED",
      `capability ${capability} not found on peer ${peer.bundle.org_id}`,
    );
  }
  return card;
}

export function buildSignedRequestEnvelope(params: {
  identity: LocalNodeIdentity;
  peer: VerifiedPeer;
  operation: Action;
  resource: string;
  parameters: { [key: string]: JsonValue };
  capabilityId?: string;
  nowIso?: string;
}): {
  envelope: Envelope;
  wire: Uint8Array;
  taskId: string;
  traceId: string;
} {
  const nowIso = params.nowIso ?? new Date().toISOString();
  const suffix = randomUUID();
  const taskId = `task-ts-${suffix}`;
  const traceId = `trace-ts-${suffix}`;
  const grantId = params.capabilityId ?? `grant-ts-${suffix}`;
  const requester = identityChainOf(params.identity);

  const traceBudget: TraceBudget = {
    budget_hash: "sha256:l0-budget",
    max_cost: "10",
    currency: null,
    max_effect_count: 1,
    max_affected_upper_bound: 1,
    impact_scope: params.resource,
    root_signature: {
      key_id: params.identity.humanKeyId,
      algorithm: "Ed25519",
      value: "",
    },
  };
  traceBudget.root_signature = signRecordExcluding(
    traceBudget as unknown as Record<string, unknown>,
    ["root_signature"],
    params.identity.humanPrivateKey,
    params.identity.humanKeyId,
  );

  const request: DecisionRequest = {
    record_type: "DecisionRequest",
    network_id: params.identity.networkId,
    task_id: taskId,
    trace_id: traceId,
    requester,
    resource_org_id: params.peer.bundle.org_id,
    resource: params.resource,
    operation: params.operation,
    parameters: params.parameters,
    trace_budget: traceBudget,
    impact_checkpoint: null,
    parent_capability_id: null,
  };

  const constraints: NormalizedConstraints = {
    max_cost: "10",
    currency: null,
    max_effect_count: 1,
    rate_limit: { count: 100, window_seconds: 60 },
    data_scope: params.resource,
    regions: ["local"],
    max_delegation_depth: 0,
  };
  const executor: EndpointRef = {
    org_id: params.peer.bundle.org_id,
    harness_id: params.peer.bundle.harness_id,
    instance_id: params.peer.bundle.instance_id,
  };
  const issuer: EndpointRef = {
    org_id: params.identity.orgId,
    harness_id: params.identity.harnessId,
    instance_id: params.identity.instanceId,
  };
  const riskClass = params.operation === "resource.read" ? "A" : "B";
  const sideEffect = params.operation === "resource.read" ? "none" : "reversible";
  const digestInput: OperationDigestInput = {
    digest_domain: "a2a-operation-digest/v0.2",
    normalization_version: "postgres-ledger/v1.0.0",
    network_id: params.identity.networkId,
    constitution_hash: params.identity.constitutionHash,
    trace_id: traceId,
    task_id: taskId,
    caller: requester,
    resource_org_id: params.peer.bundle.org_id,
    executor,
    resource: params.resource,
    operation: params.operation,
    parameters: params.parameters,
    risk_class: riskClass,
    side_effect: sideEffect,
    normalized_constraints: constraints,
    compensation_plan: null,
  };
  const capabilityGrant: CapabilityGrant = {
    record_type: "CapabilityGrant",
    spec_version: SPEC_VERSION,
    capability_id: grantId,
    network_id: params.identity.networkId,
    constitution_hash: params.identity.constitutionHash,
    issuer,
    audience: executor,
    subject: requester,
    resource: params.resource,
    operation: params.operation,
    risk_class: riskClass,
    side_effect: sideEffect,
    constraints,
    task_id: taskId,
    trace_budget_hash: traceBudget.budget_hash,
    operation_digest: operationDigest(digestInput),
    approval_refs: [],
    dual_control_group_id: null,
    revocation_epochs: {
      caller_org: { org_id: params.identity.orgId, epoch: 1 },
      resource_org: { org_id: params.peer.bundle.org_id, epoch: 1 },
    },
    revocation_proofs: [],
    execution_fence: null,
    single_use: false,
    nonce: `grant-nonce-ts-${suffix}`,
    not_before: offsetIso(nowIso, -60),
    expires_at: offsetIso(nowIso, 300),
    parent_capability_id: null,
    issuer_signature: {
      key_id: params.identity.orgKeyId,
      algorithm: "Ed25519",
      value: "",
    },
  };
  capabilityGrant.issuer_signature = signRecordExcluding(
    capabilityGrant as unknown as Record<string, unknown>,
    ["issuer_signature"],
    params.identity.orgPrivateKey,
    params.identity.orgKeyId,
  );

  const baseEnvelope: Envelope = {
    spec_version: SPEC_VERSION,
    network_id: params.identity.networkId,
    constitution_hash: params.identity.constitutionHash,
    message_id: `message-ts-${suffix}`,
    message_type: "task.offer",
    trace_id: traceId,
    causation_id: null,
    parent_envelope_hash: null,
    sender: requester,
    recipient: {
      org_id: params.peer.bundle.org_id,
      harness_id: params.peer.bundle.harness_id,
      instance_id: params.peer.bundle.instance_id,
    },
    issued_at: offsetIso(nowIso, -60),
    expires_at: offsetIso(nowIso, 300),
    deadline: offsetIso(nowIso, 240),
    nonce: `nonce-ts-${suffix}`,
    idempotency_key: `idem-ts-${suffix}`,
    hop: { remaining: 4, path_hash: [] },
    capability_id: grantId,
    payload: {
      media_type: "",
      encryption: {
        algorithm: "",
        suite: "",
        recipient_key_id: `${params.peer.bundle.org_id}-encryption`,
        encapsulated_key: "",
        aad_hash: "",
      },
      ciphertext: "",
      plaintext_hash: "",
    },
    critical_extensions: [],
    signature: {
      key_id: params.identity.instanceKeyId,
      algorithm: "Ed25519",
      value: "",
    },
  };

  const plaintext = new TextEncoder().encode(
    JSON.stringify({
      extension: CALLER_GRANT_EXTENSION,
      request,
      capability_grant: capabilityGrant,
    }),
  );
  const envelope = sealAndSignEnvelope(
    baseEnvelope,
    plaintext,
    params.peer.encryptionPublicKey,
    params.identity.instancePrivateKey,
    params.identity.instanceKeyId,
  );
  return {
    envelope,
    wire: encodeEnvelope(envelope),
    taskId,
    traceId,
  };
}

export function decodeAndVerifyRemoteResponse(params: {
  identity: LocalNodeIdentity;
  peer: VerifiedPeer;
  expectedTaskId: string;
  responseWire: Uint8Array;
  nowIso?: string;
}): { receipt: TaskReceipt; result: JsonValue } {
  const nowIso = params.nowIso ?? new Date().toISOString();
  const parsedRaw = parseStrictIjson(params.responseWire) as Record<string, unknown>;
  if (parsedRaw.error !== undefined && parsedRaw.spec_version === undefined) {
    const code = typeof parsedRaw.error === "string" ? parsedRaw.error : "REMOTE_ERROR";
    const msg = typeof parsedRaw.message === "string" ? parsedRaw.message : "remote error";
    throw new A2aError("ENV_PAYLOAD_INVALID", `${code}: ${msg}`);
  }

  const envelope = decodeEnvelope(params.responseWire, params.peer.instancePublicKey, nowIso);
  const plaintext = openEnvelope(envelope, params.identity.encryptionPrivateKey);

  if (
    envelope.sender.org_id !== params.peer.bundle.org_id ||
    envelope.recipient.org_id !== params.identity.orgId
  ) {
    throw new A2aError("ENV_NETWORK_MISMATCH", "response sender/recipient org mismatch");
  }

  const payload = parseStrictIjson(plaintext) as Record<string, unknown>;
  if (envelope.message_type === "task.error") {
    const code = typeof payload.code === "string" ? payload.code : "REMOTE_ERROR";
    const msg = typeof payload.message === "string" ? payload.message : "request rejected";
    if (code === "PolicyRiskEscalationDenied") {
      throw new A2aError("POLICY_RISK_ESCALATION_DENIED", msg);
    }
    throw new A2aError("ENV_PAYLOAD_INVALID", `${code}: ${msg}`);
  }
  if (envelope.message_type !== "task.result") {
    throw new A2aError(
      "ENV_PAYLOAD_INVALID",
      `unexpected response message_type: ${envelope.message_type}`,
    );
  }

  const receipt = payload.receipt as unknown as TaskReceipt;
  verifyTaskReceipt(receipt, params.peer.orgPublicKey);
  if (receipt.task_id !== params.expectedTaskId || receipt.task_state !== "succeeded") {
    throw new A2aError("RCPT_INVALID_SIGNATURE", "remote receipt task_id or task_state mismatch");
  }

  return {
    receipt,
    result: payload.result as JsonValue,
  };
}

/**
 * Execute an A-class `resource.read` call against a Rust or TS `a2a-node`
 * through a blind WebSocket relay. B/C operations fail closed before any
 * envelope is constructed.
 */
export async function callViaRelay(params: RemoteCallParams): Promise<RemoteCallResult> {
  const operation = params.operation ?? "resource.read";
  const card = findCapabilityCard(params.peer, params.capability);
  if (
    operation !== "resource.read" ||
    card.risk_class !== "A" ||
    card.side_effect !== "none" ||
    card.requires_human_approval ||
    !card.actions.includes("resource.read")
  ) {
    throw new A2aError(
      "POLICY_RISK_ESCALATION_DENIED",
      `refusing ${operation} on ${params.capability}: L0/SDK lightweight path only executes A-class resource.read; B/C operations require the L1 dual-human approval path`,
    );
  }
  if (params.resource !== card.resource) {
    throw new A2aError(
      "ENV_PAYLOAD_INVALID",
      `resource ${params.resource} does not match capability card resource ${card.resource}`,
    );
  }

  const nowIso = params.nowIso ?? new Date().toISOString();
  const { wire, taskId, traceId } = buildSignedRequestEnvelope({
    identity: params.identity,
    peer: params.peer,
    operation: "resource.read",
    resource: card.resource,
    parameters: params.parameters ?? {},
    nowIso,
  });

  const responseWire = await sendEnvelope(params.relayUrl, wire, {
    allowInsecureLoopback: params.allowInsecureLoopback,
  });
  const verified = decodeAndVerifyRemoteResponse({
    identity: params.identity,
    peer: params.peer,
    expectedTaskId: taskId,
    responseWire,
  });

  return {
    taskId,
    traceId,
    receipt: verified.receipt,
    result: verified.result,
    requestWire: wire,
    responseWire,
  };
}
