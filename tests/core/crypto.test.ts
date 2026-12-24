import * as assert from "node:assert/strict";
import { test } from "node:test";
import {
  aes128EcbEncrypt,
  aes128GcmDecrypt,
  aes128GcmEncrypt,
  deriveKPiaFromTail,
  hmacSha256
} from "../../src/core/crypto.ts";
import { K_FIXED } from "../../src/core/constants.ts";

test("AES-128-ECB satisfies FIPS-197 vector", () => {
  const key = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
  const block = Buffer.from("00112233445566778899aabbccddeeff", "hex");
  assert.equal(aes128EcbEncrypt(key, block).toString("hex"), "69c4e0d86a7b0430d8cdb78070b4c55a");
});

test("AES-128-GCM satisfies NIST SP 800-38D test case 2 and verifies tags", () => {
  const key = Buffer.alloc(16, 0);
  const iv = Buffer.alloc(12, 0);
  const plaintext = Buffer.alloc(16, 0);
  const { ciphertext, tag } = aes128GcmEncrypt(key, iv, plaintext);
  assert.equal(ciphertext.toString("hex"), "0388dace60b6a392f328c2b971b2fe78");
  assert.equal(tag.toString("hex"), "ab6e47d42cec13bdf53a67b21257bddf");
  assert.deepEqual(aes128GcmDecrypt(key, iv, ciphertext, tag), plaintext);

  const badTag = Buffer.from(tag);
  badTag[0] ^= 0x01;
  assert.throws(() => aes128GcmDecrypt(key, iv, ciphertext, badTag), /tag mismatch/i);
  const badCiphertext = Buffer.from(ciphertext);
  badCiphertext[0] ^= 0x01;
  assert.throws(() => aes128GcmDecrypt(key, iv, badCiphertext, tag), /tag mismatch/i);
});

test("HMAC-SHA256 and K_pia tail+1 derivation matches the v4.0.1 doc vector", () => {
  const key = Buffer.from("key", "ascii");
  assert.equal(
    hmacSha256(key, Buffer.from("The quick brown fox jumps over the lazy dog", "ascii")).toString("hex"),
    "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
  );

  // §24.1: tail ...0f -> K_pia dee89d0061ba8bb69f812b5aa4a60b42
  const tail = Buffer.from("f9bdae7aca1ad184d00e891b8c8ffd3f000102030405060708090a0b0c0d0e0f", "hex");
  assert.equal(deriveKPiaFromTail(tail).toString("hex"), "dee89d0061ba8bb69f812b5aa4a60b42");
  assert.equal(K_FIXED.toString("ascii"), "ABCDEFGHIJKLMNOP");

  // Increment is mod 256 on byte 31 only (no carry into byte 30).
  const boundaryTail = Buffer.alloc(32, 0);
  boundaryTail[30] = 0xaa;
  boundaryTail[31] = 0xff;
  const expectedModified = Buffer.from(boundaryTail);
  expectedModified[31] = 0x00;
  assert.deepEqual(deriveKPiaFromTail(boundaryTail), hmacSha256(K_FIXED, expectedModified).subarray(0, 16));
});
