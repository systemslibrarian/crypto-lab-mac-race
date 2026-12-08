import { aesBlockEncrypt, cmacBytes } from '../../cmac';
import { equalTag, rawCbcMac } from '../../cbcmac/cbcmac';
import { resumeSha256FromDigest, sha256HexCore, sha256Pad } from '../../sha256core';

/**
 * Block-level building blocks for the lecture-note exercises, on this lab's
 * existing WebCrypto AES path (noble remains an independent test oracle only).
 */
export const N = 16;
export { equalTag, rawCbcMac, sha256Pad };

export const randomBytes = (length: number): Uint8Array => crypto.getRandomValues(new Uint8Array(length));
export const toHex = (bytes: Uint8Array): string => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
export const fromHex = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}

export function xor(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts[0]!.length);
  for (const part of parts) {
    if (part.length !== out.length) throw new Error('XOR inputs must have equal length.');
    for (let index = 0; index < out.length; index += 1) out[index] = out[index]! ^ part[index]!;
  }
  return out;
}

export function blocks(value: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let start = 0; start < value.length; start += N) out.push(value.slice(start, start + N));
  return out;
}

/** E_K(x): one AES-128 block call. */
export const E = (key: Uint8Array, block: Uint8Array): Promise<Uint8Array> => aesBlockEncrypt(key, block);

const toBuffer = (bytes: Uint8Array): ArrayBuffer => new Uint8Array(bytes).buffer;

/** CBC encryption without padding: returns C1..Cm for whole-block M under IV. */
export async function cbcEncrypt(key: Uint8Array, iv: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  const imported = await crypto.subtle.importKey('raw', toBuffer(key), { name: 'AES-CBC' }, false, ['encrypt']);
  const out = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: toBuffer(iv) }, imported, toBuffer(message)));
  return out.slice(0, message.length); // drop WebCrypto's PKCS#7 padding block
}

/**
 * CBC decryption without padding. WebCrypto only decrypts PKCS#7-padded data,
 * so append the block that decrypts to a full padding block: C_{m+1} =
 * E_K(0x10^16 ⊕ C_m). WebCrypto then strips exactly that block.
 */
export async function cbcDecrypt(key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array> {
  if (ciphertext.length === 0 || ciphertext.length % N) throw new Error('CBC ciphertext must be whole blocks.');
  const last = ciphertext.slice(-N);
  const extra = await E(key, xor(new Uint8Array(N).fill(16), last));
  const imported = await crypto.subtle.importKey('raw', toBuffer(key), { name: 'AES-CBC' }, false, ['decrypt']);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: toBuffer(iv) }, imported, toBuffer(concat(ciphertext, extra))));
}

export async function cmac(key: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  return fromHex((await cmacBytes(key, message)).tagHex);
}

export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const imported = await crypto.subtle.importKey('raw', toBuffer(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', imported, toBuffer(data)));
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', toBuffer(data)));
}

/** The lab's own from-scratch SHA-256 core: resume from a digest (length extension). */
export function sha256Resume(digest: Uint8Array, processedBytes: number, suffix: Uint8Array): Uint8Array {
  return fromHex(resumeSha256FromDigest(toHex(digest), processedBytes, suffix));
}
export const sha256Core = (data: Uint8Array): Uint8Array => fromHex(sha256HexCore(data));

/** 128-bit big-endian encoding of a count, used as the ⟨m⟩ block. */
export function countBlock(count: number): Uint8Array {
  const out = new Uint8Array(N);
  let value = BigInt(count);
  for (let index = N - 1; index >= 0; index -= 1) { out[index] = Number(value & 255n); value >>= 8n; }
  return out;
}

/** X0 + i mod 2^128, big-endian. */
export function addCounter(x0: Uint8Array, i: number): Uint8Array {
  const out = x0.slice();
  let carry = i;
  for (let index = N - 1; index >= 0 && carry > 0; index -= 1) {
    const sum = out[index]! + (carry & 255);
    out[index] = sum & 255;
    carry = (carry >>> 8) + (sum >> 8);
  }
  return out;
}
