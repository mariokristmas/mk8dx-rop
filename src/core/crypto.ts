/**
 * Pia LAN crypto helpers using Node's built-in crypto module.
 *
 * - AES-128-ECB (single block) for K_req = ECB(K_fixed, N)
 * - AES-128-GCM (12-byte nonce, 16-byte tag, empty AAD) for type-2 / type-0
 * - HMAC-SHA256 for K_pia = HMAC-SHA256(K_fixed, tail')[0:16]
 */

import * as crypto from "node:crypto";
import { K_FIXED } from "./constants.ts";

export interface GcmEncryptResult {
  ciphertext: Buffer;
  tag: Buffer;
}

export function aes128EcbEncrypt(key: Buffer, block: Buffer): Buffer {
  if (key.length !== 16) {
    throw new Error(`AES-128-ECB key must be 16 bytes, got ${key.length}`);
  }
  if (block.length !== 16) {
    throw new Error(`AES-128-ECB block must be 16 bytes, got ${block.length}`);
  }
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

export function aes128GcmEncrypt(key: Buffer, iv: Buffer, plaintext: Buffer): GcmEncryptResult {
  if (key.length !== 16) {
    throw new Error(`AES-128-GCM key must be 16 bytes, got ${key.length}`);
  }
  if (iv.length !== 12) {
    throw new Error(`AES-128-GCM nonce must be 12 bytes, got ${iv.length}`);
  }
  const cipher = crypto.createCipheriv("aes-128-gcm", key, iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.alloc(0));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ciphertext, tag };
}

export function aes128GcmDecrypt(key: Buffer, iv: Buffer, ciphertext: Buffer, tag: Buffer): Buffer {
  if (key.length !== 16) {
    throw new Error(`AES-128-GCM key must be 16 bytes, got ${key.length}`);
  }
  if (iv.length !== 12) {
    throw new Error(`AES-128-GCM nonce must be 12 bytes, got ${iv.length}`);
  }
  if (tag.length !== 16) {
    throw new Error(`AES-128-GCM tag must be 16 bytes, got ${tag.length}`);
  }
  const decipher = crypto.createDecipheriv("aes-128-gcm", key, iv, { authTagLength: 16 });
  decipher.setAAD(Buffer.alloc(0));
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (err) {
    throw new Error(`AES-GCM tag mismatch: ${(err as Error).message}`);
  }
}

export function hmacSha256(key: Buffer, data: Buffer): Buffer {
  return crypto.createHmac("sha256", key).update(data).digest();
}

/**
 * K_pia = HMAC-SHA256(K_fixed, tail with byte 31 incremented mod 256)[0:16].
 * Only byte 31 changes; there is no carry into other bytes.
 */
export function deriveKPiaFromTail(tail: Buffer): Buffer {
  if (tail.length !== 32) {
    throw new Error(`Pia session tail must be 32 bytes, got ${tail.length}`);
  }
  const modified = Buffer.from(tail);
  modified[31] = (modified[31] + 1) & 0xff;
  return Buffer.from(hmacSha256(K_FIXED, modified).subarray(0, 16));
}
