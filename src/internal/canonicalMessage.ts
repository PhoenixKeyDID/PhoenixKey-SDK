const encoder = new TextEncoder();

/**
 * Nối `domainPrefix` với các field, mỗi field đóng khung bằng **4 byte độ dài
 * big-endian** — bản TypeScript của `CanonicalMessage.build`.
 */
export function canonicalMessage(domainPrefix: string, fields: string[]): Uint8Array {
  const prefix = encoder.encode(domainPrefix);
  const encoded = fields.map((f) => encoder.encode(f));

  let total = prefix.length;
  for (const f of encoded) total += 4 + f.length;

  const out = new Uint8Array(total);
  out.set(prefix, 0);
  let at = prefix.length;
  for (const f of encoded) {
    const len = f.length;
    out[at] = (len >>> 24) & 0xff;
    out[at + 1] = (len >>> 16) & 0xff;
    out[at + 2] = (len >>> 8) & 0xff;
    out[at + 3] = len & 0xff;
    at += 4;
    out.set(f, at);
    at += len;
  }
  return out;
}
