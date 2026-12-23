/**
 * Minimal RFC 8949 CBOR decoder for WebAuthn attestationObject & COSE_Key parsing.
 * Zero external dependencies. Supports definite-length major types 0..7.
 */

export type CborValue =
  | number
  | bigint
  | boolean
  | null
  | Uint8Array
  | string
  | CborValue[]
  | Map<CborValue, CborValue>;

const decoder = new TextDecoder("utf-8", { fatal: true });

export const MAX_CBOR_DEPTH = 32;

export function decodeCbor(data: Uint8Array): { value: CborValue; bytesRead: number } {
  const result = decodeItem(data, 0, 0);
  return { value: result.value, bytesRead: result.offset };
}

export function decodeCborExact(data: Uint8Array): CborValue {
  const { value, bytesRead } = decodeCbor(data);
  if (bytesRead !== data.length) {
    throw new Error(`Trailing CBOR bytes: read ${bytesRead} of ${data.length}`);
  }
  return value;
}

function mapKeyIdentity(key: CborValue): string | undefined {
  if (key instanceof Uint8Array) {
    let hex = "";
    for (const byte of key) hex += byte.toString(16).padStart(2, "0");
    return `bytes:${hex}`;
  }
  if (typeof key === "string") return `text:${key}`;
  if (typeof key === "number") return `int:${key}`;
  if (typeof key === "bigint") return `int:${key}`;
  if (typeof key === "boolean") return `bool:${key}`;
  if (key === null) return "null";
  return undefined; // array / map keys are not used by WebAuthn and keep identity semantics
}

function decodeItem(data: Uint8Array, offset: number, depth: number): { value: CborValue; offset: number } {
  if (depth > MAX_CBOR_DEPTH) {
    throw new Error(`CBOR nesting depth exceeds limit (${MAX_CBOR_DEPTH})`);
  }
  if (offset >= data.length) {
    throw new Error("Unexpected end of CBOR input");
  }
  const initial = data[offset]!;
  const majorType = initial >> 5;
  const additional = initial & 0x1f;
  let pos = offset + 1;

  const readLength = (): number => {
    if (additional < 24) return additional;
    if (additional === 24) {
      if (pos + 1 > data.length) throw new Error("Truncated CBOR uint8");
      const val = data[pos]!;
      pos += 1;
      return val;
    }
    if (additional === 25) {
      if (pos + 2 > data.length) throw new Error("Truncated CBOR uint16");
      const val = (data[pos]! << 8) | data[pos + 1]!;
      pos += 2;
      return val;
    }
    if (additional === 26) {
      if (pos + 4 > data.length) throw new Error("Truncated CBOR uint32");
      const val =
        ((data[pos]! << 24) | (data[pos + 1]! << 16) | (data[pos + 2]! << 8) | data[pos + 3]!) >>> 0;
      pos += 4;
      return val;
    }
    if (additional === 27) {
      if (pos + 8 > data.length) throw new Error("Truncated CBOR uint64");
      const hi =
        ((data[pos]! << 24) | (data[pos + 1]! << 16) | (data[pos + 2]! << 8) | data[pos + 3]!) >>> 0;
      const lo =
        ((data[pos + 4]! << 24) | (data[pos + 5]! << 16) | (data[pos + 6]! << 8) | data[pos + 7]!) >>> 0;
      pos += 8;
      const num = hi * 0x100000000 + lo;
      if (!Number.isSafeInteger(num)) {
        throw new Error("CBOR integer exceeds safe JS integer range");
      }
      return num;
    }
    throw new Error(`Unsupported CBOR additional info: ${additional}`);
  };

  switch (majorType) {
    case 0: {
      // Unsigned integer
      const value = readLength();
      return { value, offset: pos };
    }
    case 1: {
      // Negative integer: -1 - n
      const n = readLength();
      return { value: -1 - n, offset: pos };
    }
    case 2: {
      // Byte string
      const len = readLength();
      if (pos + len > data.length) throw new Error("Truncated CBOR byte string");
      const bytes = data.slice(pos, pos + len);
      return { value: bytes, offset: pos + len };
    }
    case 3: {
      // Text string
      const len = readLength();
      if (pos + len > data.length) throw new Error("Truncated CBOR text string");
      const text = decoder.decode(data.subarray(pos, pos + len));
      return { value: text, offset: pos + len };
    }
    case 4: {
      // Array
      const len = readLength();
      if (len > data.length - pos) throw new Error("Truncated CBOR array");
      const arr: CborValue[] = [];
      for (let i = 0; i < len; i++) {
        const item = decodeItem(data, pos, depth + 1);
        arr.push(item.value);
        pos = item.offset;
      }
      return { value: arr, offset: pos };
    }
    case 5: {
      // Map
      const len = readLength();
      if (len > Math.floor((data.length - pos) / 2)) throw new Error("Truncated CBOR map");
      const map = new Map<CborValue, CborValue>();
      const seenKeys = new Set<string>();
      for (let i = 0; i < len; i++) {
        const k = decodeItem(data, pos, depth + 1);
        pos = k.offset;
        // RFC 8949 §5.6: a map with duplicate keys is not valid. Reject it instead of letting the last
        // value silently win, so authenticator data cannot carry two conflicting COSE parameters.
        const identity = mapKeyIdentity(k.value);
        if (identity !== undefined) {
          if (seenKeys.has(identity)) throw new Error("Duplicate CBOR map key");
          seenKeys.add(identity);
        }
        const v = decodeItem(data, pos, depth + 1);
        pos = v.offset;
        map.set(k.value, v.value);
      }
      return { value: map, offset: pos };
    }
    case 6: {
      // Semantic tag (skip tag number, decode wrapped item)
      readLength();
      return decodeItem(data, pos, depth + 1);
    }
    case 7: {
      if (additional === 20) return { value: false, offset: pos };
      if (additional === 21) return { value: true, offset: pos };
      if (additional === 22 || additional === 23) return { value: null, offset: pos };
      throw new Error(`Unsupported CBOR simple/float value: ${additional}`);
    }
    default:
      throw new Error(`Invalid CBOR major type: ${majorType}`);
  }
}
