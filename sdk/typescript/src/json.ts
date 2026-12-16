import { createHash } from "node:crypto";
import { A2aError } from "./errors.js";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

const MAX_SAFE_INT = 9_007_199_254_740_991n;
const MIN_SAFE_INT = -9_007_199_254_740_991n;
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });
const utf8Encoder = new TextEncoder();

class StrictJsonParser {
  private readonly src: string;
  private pos = 0;

  constructor(src: string) {
    this.src = src;
  }

  parse(): JsonValue {
    this.skipWhitespace();
    const value = this.parseValue();
    this.skipWhitespace();
    if (this.pos !== this.src.length) {
      throw new A2aError("ENV_PAYLOAD_INVALID", "trailing characters after JSON value");
    }
    return value;
  }

  private skipWhitespace(): void {
    while (this.pos < this.src.length) {
      const ch = this.src.charCodeAt(this.pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        this.pos += 1;
      } else {
        break;
      }
    }
  }

  private parseValue(): JsonValue {
    if (this.pos >= this.src.length) {
      throw new A2aError("ENV_PAYLOAD_INVALID", "unexpected end of JSON input");
    }
    const ch = this.src[this.pos];
    switch (ch) {
      case "{":
        return this.parseObject();
      case "[":
        return this.parseArray();
      case '"':
        return this.parseString();
      case "t":
        this.expectLiteral("true");
        return true;
      case "f":
        this.expectLiteral("false");
        return false;
      case "n":
        this.expectLiteral("null");
        return null;
      default:
        if (ch === "-" || (ch !== undefined && ch >= "0" && ch <= "9")) {
          return this.parseNumber();
        }
        throw new A2aError("ENV_PAYLOAD_INVALID", `unexpected JSON token at offset ${this.pos}`);
    }
  }

  private expectLiteral(literal: string): void {
    if (!this.src.startsWith(literal, this.pos)) {
      throw new A2aError("ENV_PAYLOAD_INVALID", `expected ${literal} at offset ${this.pos}`);
    }
    this.pos += literal.length;
  }

  private parseObject(): { [key: string]: JsonValue } {
    this.pos += 1; // '{'
    this.skipWhitespace();
    const out: { [key: string]: JsonValue } = {};
    const seen = new Set<string>();
    if (this.src[this.pos] === "}") {
      this.pos += 1;
      return out;
    }
    while (true) {
      this.skipWhitespace();
      if (this.src[this.pos] !== '"') {
        throw new A2aError("ENV_PAYLOAD_INVALID", `expected object key at offset ${this.pos}`);
      }
      const key = this.parseString();
      if (seen.has(key)) {
        throw new A2aError("ENV_PAYLOAD_INVALID", `duplicate object key: ${key}`);
      }
      seen.add(key);

      this.skipWhitespace();
      if (this.src[this.pos] !== ":") {
        throw new A2aError("ENV_PAYLOAD_INVALID", `expected ':' at offset ${this.pos}`);
      }
      this.pos += 1;
      this.skipWhitespace();
      const val = this.parseValue();
      Object.defineProperty(out, key, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      this.skipWhitespace();
      const next = this.src[this.pos];
      if (next === "}") {
        this.pos += 1;
        return out;
      }
      if (next !== ",") {
        throw new A2aError("ENV_PAYLOAD_INVALID", `expected ',' or '}' at offset ${this.pos}`);
      }
      this.pos += 1;
    }
  }

  private parseArray(): JsonValue[] {
    this.pos += 1; // '['
    this.skipWhitespace();
    const out: JsonValue[] = [];
    if (this.src[this.pos] === "]") {
      this.pos += 1;
      return out;
    }
    while (true) {
      this.skipWhitespace();
      out.push(this.parseValue());
      this.skipWhitespace();
      const next = this.src[this.pos];
      if (next === "]") {
        this.pos += 1;
        return out;
      }
      if (next !== ",") {
        throw new A2aError("ENV_PAYLOAD_INVALID", `expected ',' or ']' at offset ${this.pos}`);
      }
      this.pos += 1;
    }
  }

  private parseString(): string {
    this.pos += 1; // opening '"'
    let out = "";
    while (this.pos < this.src.length) {
      const ch = this.src.charCodeAt(this.pos);
      if (ch === 0x22) {
        this.pos += 1;
        return out;
      }
      if (ch < 0x20) {
        throw new A2aError("ENV_PAYLOAD_INVALID", "unescaped control character in JSON string");
      }
      if (ch === 0x5c) {
        this.pos += 1;
        if (this.pos >= this.src.length) {
          throw new A2aError("ENV_PAYLOAD_INVALID", "unterminated escape in JSON string");
        }
        const esc = this.src[this.pos];
        this.pos += 1;
        switch (esc) {
          case '"':
            out += '"';
            break;
          case "\\":
            out += "\\";
            break;
          case "/":
            out += "/";
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const code = this.parseHex4();
            if (code >= 0xd800 && code <= 0xdbff) {
              if (this.src.slice(this.pos, this.pos + 2) !== "\\u") {
                throw new A2aError("ENV_PAYLOAD_INVALID", "lone high surrogate in JSON string");
              }
              this.pos += 2;
              const low = this.parseHex4();
              if (low < 0xdc00 || low > 0xdfff) {
                throw new A2aError("ENV_PAYLOAD_INVALID", "invalid surrogate pair in JSON string");
              }
              out += String.fromCharCode(code, low);
            } else if (code >= 0xdc00 && code <= 0xdfff) {
              throw new A2aError("ENV_PAYLOAD_INVALID", "lone low surrogate in JSON string");
            } else {
              out += String.fromCharCode(code);
            }
            break;
          }
          default:
            throw new A2aError("ENV_PAYLOAD_INVALID", `invalid escape \\${esc}`);
        }
      } else {
        // Reject lone surrogates in raw source as well.
        if (ch >= 0xd800 && ch <= 0xdbff) {
          const low = this.src.charCodeAt(this.pos + 1);
          if (!(low >= 0xdc00 && low <= 0xdfff)) {
            throw new A2aError("ENV_PAYLOAD_INVALID", "lone high surrogate in JSON string");
          }
          out += this.src.slice(this.pos, this.pos + 2);
          this.pos += 2;
        } else if (ch >= 0xdc00 && ch <= 0xdfff) {
          throw new A2aError("ENV_PAYLOAD_INVALID", "lone low surrogate in JSON string");
        } else {
          out += this.src[this.pos];
          this.pos += 1;
        }
      }
    }
    throw new A2aError("ENV_PAYLOAD_INVALID", "unterminated JSON string");
  }

  private parseHex4(): number {
    if (this.pos + 4 > this.src.length) {
      throw new A2aError("ENV_PAYLOAD_INVALID", "truncated unicode escape");
    }
    const hex = this.src.slice(this.pos, this.pos + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
      throw new A2aError("ENV_PAYLOAD_INVALID", `invalid unicode escape \\u${hex}`);
    }
    this.pos += 4;
    return Number.parseInt(hex, 16);
  }

  private parseNumber(): number {
    const start = this.pos;
    if (this.src[this.pos] === "-") {
      this.pos += 1;
    }
    if (this.pos >= this.src.length) {
      throw new A2aError("ENV_PAYLOAD_INVALID", "invalid JSON number");
    }
    if (this.src[this.pos] === "0") {
      this.pos += 1;
      const next = this.src[this.pos];
      if (next !== undefined && next >= "0" && next <= "9") {
        throw new A2aError("ENV_PAYLOAD_INVALID", "leading zero in JSON number");
      }
    } else if (this.src[this.pos]! >= "1" && this.src[this.pos]! <= "9") {
      while (
        this.pos < this.src.length &&
        this.src[this.pos]! >= "0" &&
        this.src[this.pos]! <= "9"
      ) {
        this.pos += 1;
      }
    } else {
      throw new A2aError("ENV_PAYLOAD_INVALID", "invalid JSON number");
    }

    if (this.src[this.pos] === ".") {
      this.pos += 1;
      const fracStart = this.pos;
      while (
        this.pos < this.src.length &&
        this.src[this.pos]! >= "0" &&
        this.src[this.pos]! <= "9"
      ) {
        this.pos += 1;
      }
      if (this.pos === fracStart) {
        throw new A2aError("ENV_PAYLOAD_INVALID", "missing fraction digits in JSON number");
      }
      throw new A2aError("ENV_PAYLOAD_INVALID", "non-integer JSON number rejected by I-JSON");
    }
    if (this.src[this.pos] === "e" || this.src[this.pos] === "E") {
      throw new A2aError("ENV_PAYLOAD_INVALID", "exponent JSON number rejected by I-JSON");
    }

    const token = this.src.slice(start, this.pos);
    const big = BigInt(token);
    if (big < MIN_SAFE_INT || big > MAX_SAFE_INT) {
      throw new A2aError("ENV_PAYLOAD_INVALID", `unsafe I-JSON integer: ${token}`);
    }
    return big === 0n ? 0 : Number(big);
  }
}

/**
 * Parse strict I-JSON: rejects duplicate object keys at any nesting depth,
 * non-integer floats/exponents, and integers outside IEEE-754 safe range.
 */
export function parseStrictIjson(raw: string | Uint8Array): JsonValue {
  const text = typeof raw === "string" ? raw : utf8Decoder.decode(raw);
  return new StrictJsonParser(text).parse();
}

/**
 * Validate an already-constructed JS value for I-JSON safe numbers.
 */
export function validateIjsonValue(value: unknown): void {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw new A2aError("POLICY_DIGEST_INPUT_INVALID", "parameters contain a non-I-JSON number");
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      validateIjsonValue(item);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const item of Object.values(value)) {
      validateIjsonValue(item);
    }
  }
}

/**
 * Canonicalize a JSON value per RFC 8785 (JSON Canonicalization Scheme).
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new A2aError("ENV_PAYLOAD_INVALID", "non-finite number cannot be serialized in JCS");
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === "string") {
    if (!isWellFormedUnicode(value)) {
      throw new A2aError("ENV_PAYLOAD_INVALID", "lone surrogate cannot be serialized in JCS");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? "null" : canonicalizeJcs(item)));
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs: string[] = [];
    for (const key of keys) {
      const prop = record[key];
      if (prop === undefined) {
        continue;
      }
      if (!isWellFormedUnicode(key)) {
        throw new A2aError("ENV_PAYLOAD_INVALID", "lone surrogate key in JCS");
      }
      pairs.push(`${JSON.stringify(key)}:${canonicalizeJcs(prop)}`);
    }
    return `{${pairs.join(",")}}`;
  }
  throw new A2aError("ENV_PAYLOAD_INVALID", `unsupported type in JCS: ${typeof value}`);
}

function isWellFormedUnicode(str: string): boolean {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = str.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return false;
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

export function jcsBytes(value: unknown): Uint8Array {
  return utf8Encoder.encode(canonicalizeJcs(value));
}

export function base64UrlNoPad(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function decodeBase64UrlNoPad(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "invalid base64url string");
  }
  const pad = (4 - (value.length % 4)) % 4;
  const standard = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad);
  const decoded = new Uint8Array(Buffer.from(standard, "base64"));
  if (base64UrlNoPad(decoded) !== value) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "non-canonical base64url trailing bits");
  }
  return decoded;
}

export function sha256Bytes(bytes: Uint8Array): string {
  const digest = createHash("sha256").update(bytes).digest();
  return `sha256:${base64UrlNoPad(digest)}`;
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function sha256Jcs(value: unknown): string {
  return sha256Bytes(jcsBytes(value));
}
