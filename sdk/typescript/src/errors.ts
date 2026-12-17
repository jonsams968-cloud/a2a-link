export type A2aErrorCode =
  | "POLICY_DIGEST_INPUT_INVALID"
  | "POLICY_RISK_ESCALATION_DENIED"
  | "ENV_PAYLOAD_INVALID"
  | "ENV_PAYLOAD_TOO_LARGE"
  | "ENV_INVALID_SIGNATURE"
  | "ENV_UNSUPPORTED_VERSION"
  | "ENV_EXPIRED"
  | "ENV_NETWORK_MISMATCH"
  | "ID_OWNERSHIP_CHAIN_INVALID"
  | "ID_ROTATION_INVALID"
  | "ID_RECOVERY_QUORUM_MISSING"
  | "RCPT_INVALID_SIGNATURE";

export class A2aError extends Error {
  readonly code: A2aErrorCode;

  constructor(code: A2aErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = "A2aError";
    this.code = code;
  }
}
