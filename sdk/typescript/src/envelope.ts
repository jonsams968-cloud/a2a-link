import {
  HPKE_AAD_DOMAIN,
  HPKE_SUITE,
  hpkeAadBytes,
  hpkeAadHash,
  hpkeOpen,
  hpkeSeal,
  signRecordExcluding,
  verifyRecordExcluding,
  type HpkeAad,
} from "./crypto.js";
import { A2aError } from "./errors.js";
import {
  base64UrlNoPad,
  decodeBase64UrlNoPad,
  jcsBytes,
  parseStrictIjson,
  sha256Bytes,
  sha256Jcs,
} from "./json.js";
import { SPEC_VERSION, type Envelope, type TaskReceipt } from "./types.js";

export const MAX_ENVELOPE_BYTES = 1024 * 1024;

function envelopeAad(envelope: Envelope, plaintextHash: string): HpkeAad {
  return {
    aad_domain: HPKE_AAD_DOMAIN,
    network_id: envelope.network_id,
    constitution_hash: envelope.constitution_hash,
    message_id: envelope.message_id,
    sender: envelope.sender,
    recipient: envelope.recipient,
    plaintext_hash: plaintextHash,
  };
}

export function sealAndSignEnvelope(
  envelope: Envelope,
  plaintext: Uint8Array,
  recipientEncryptionPublicKey: Uint8Array,
  signingSeed: Uint8Array,
  signerKeyId: string,
): Envelope {
  const plaintextHash = sha256Bytes(plaintext);
  const aad = envelopeAad(envelope, plaintextHash);
  const aadBytes = hpkeAadBytes(aad);
  const sealed = hpkeSeal(recipientEncryptionPublicKey, aadBytes, plaintext);

  const sealedEnvelope: Envelope = {
    ...envelope,
    payload: {
      media_type: "application/json",
      encryption: {
        algorithm: "HPKE",
        suite: HPKE_SUITE,
        recipient_key_id: envelope.payload.encryption.recipient_key_id,
        encapsulated_key: base64UrlNoPad(sealed.encapsulatedKey),
        aad_hash: hpkeAadHash(aad),
      },
      ciphertext: base64UrlNoPad(sealed.ciphertext),
      plaintext_hash: plaintextHash,
    },
    signature: {
      key_id: signerKeyId,
      algorithm: "Ed25519",
      value: "",
    },
  };

  sealedEnvelope.signature = signRecordExcluding(
    sealedEnvelope as unknown as Record<string, unknown>,
    ["signature"],
    signingSeed,
    signerKeyId,
  );
  return sealedEnvelope;
}

export function encodeEnvelope(envelope: Envelope): Uint8Array {
  const bytes = jcsBytes(envelope);
  if (bytes.length > MAX_ENVELOPE_BYTES) {
    throw new A2aError("ENV_PAYLOAD_TOO_LARGE", "envelope exceeds 1 MiB limit");
  }
  return bytes;
}

export function decodeEnvelope(
  bytes: Uint8Array,
  senderInstancePublicKey: Uint8Array,
  nowIso: string = new Date().toISOString(),
): Envelope {
  if (bytes.length > MAX_ENVELOPE_BYTES) {
    throw new A2aError("ENV_PAYLOAD_TOO_LARGE", "envelope exceeds 1 MiB limit");
  }
  const envelope = parseStrictIjson(bytes) as unknown as Envelope;
  if (envelope.spec_version !== SPEC_VERSION) {
    throw new A2aError("ENV_UNSUPPORTED_VERSION", `unsupported spec_version: ${envelope.spec_version}`);
  }
  if (!Array.isArray(envelope.critical_extensions) || envelope.critical_extensions.length > 0) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "unsupported critical_extensions");
  }
  verifyRecordExcluding(
    envelope as unknown as Record<string, unknown>,
    envelope.signature,
    ["signature"],
    senderInstancePublicKey,
  );
  const nowMs = Date.parse(nowIso);
  const expMs = Date.parse(envelope.expires_at);
  if (Number.isNaN(nowMs) || Number.isNaN(expMs)) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "invalid envelope timestamp");
  }
  if (nowMs >= expMs) {
    throw new A2aError("ENV_EXPIRED", "envelope has expired");
  }
  return envelope;
}

export function openEnvelope(
  envelope: Envelope,
  recipientEncryptionPrivateKey: Uint8Array,
): Uint8Array {
  const aad = envelopeAad(envelope, envelope.payload.plaintext_hash);
  const expectedAadHash = sha256Jcs(aad);
  if (envelope.payload.encryption.aad_hash !== expectedAadHash) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "envelope aad_hash mismatch");
  }
  const encapsulatedKey = decodeBase64UrlNoPad(envelope.payload.encryption.encapsulated_key);
  const ciphertext = decodeBase64UrlNoPad(envelope.payload.ciphertext);
  const plaintext = hpkeOpen(
    recipientEncryptionPrivateKey,
    encapsulatedKey,
    hpkeAadBytes(aad),
    ciphertext,
  );
  if (sha256Bytes(plaintext) !== envelope.payload.plaintext_hash) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "plaintext_hash mismatch");
  }
  return plaintext;
}

export function verifyTaskReceipt(receipt: TaskReceipt, providerOrgPublicKey: Uint8Array): void {
  try {
    verifyRecordExcluding(
      receipt as unknown as Record<string, unknown>,
      receipt.signature,
      ["signature", "counter_signature"],
      providerOrgPublicKey,
    );
  } catch {
    throw new A2aError("RCPT_INVALID_SIGNATURE", "TaskReceipt Ed25519 signature invalid");
  }
}
