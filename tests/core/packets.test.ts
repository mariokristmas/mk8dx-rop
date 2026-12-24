import * as assert from "node:assert/strict";
import { test } from "node:test";
import {
  APPLICATION_ERROR_ARG_SIZE,
  K_FIXED,
  MAX_APPLICATION_ERROR_TEXT,
  TYPE2_MAGIC
} from "../../src/core/constants.ts";
import {
  buildApplicationErrorArg,
  requiredStoreCountForTextLength,
  validateAsciiText
} from "../../src/core/error_arg.ts";
import {
  buildType0Query,
  buildType3Request,
  decryptType2Reply,
  deriveKPiaFromBrowseReply,
  makeType2Packet,
  parseBrowseHostConnectionInfo,
  parseProtocolMessage,
  parseType3ReplyPlaintext,
  protoHeader
} from "../../src/core/wire.ts";

test("protoHeader layout and protocol parsing", () => {
  const header = protoHeader(0x530, 0x1400);
  assert.equal(header.length, 0x18);
  assert.equal(header[0], 1);
  assert.equal(header.readUInt16BE(1), 0x530);
  assert.equal(header.readBigUInt64BE(3), 0n);
  assert.equal(header.readBigUInt64BE(0x0b), 0n);
  assert.equal(header.readUInt16BE(0x13), 0x1400);

  const headerWithKey = protoHeader(0x10, 0x4400, { flags: 9, key: 0x1122334455667788n, token: 0xaabbccddeeff0011n });
  assert.equal(headerWithKey[0], 9);
  assert.equal(headerWithKey.readBigUInt64BE(3), 0x1122334455667788n);
  assert.equal(headerWithKey.readBigUInt64BE(0x0b), 0xaabbccddeeff0011n);

  const body = Buffer.from([1, 2, 3, 4]);
  const message = Buffer.concat([protoHeader(body.length, 0x1800), body]);
  const parsed = parseProtocolMessage(message);
  assert.ok(parsed);
  assert.equal(parsed.flags, 1);
  assert.equal(parsed.declaredBodyLen, 4);
  assert.equal(parsed.proto, 0x1800);
  assert.deepEqual(parsed.body, body);
  assert.equal(parseProtocolMessage(Buffer.alloc(0x17)), null);
});

test("type-2 packet encryption/decryption and IV construction", () => {
  const key = Buffer.alloc(16, 0x11);
  const payload = Buffer.concat([protoHeader(0x10, 0x4400), Buffer.alloc(0x10, 0x00)]);
  const seq = 0x0102030405060101n;
  const encrypted = makeType2Packet(payload, key, "127.0.0.1", seq, 0);

  assert.equal(encrypted.packet.length, 0x24 + 0x30);
  assert.deepEqual(encrypted.packet.subarray(0, 4), TYPE2_MAGIC);
  assert.equal(encrypted.packet[4], 2);
  assert.equal(encrypted.packet[5], 0);
  assert.equal(encrypted.packet.readBigUInt64BE(0x0c), seq);
  assert.equal(encrypted.iv.length, 12);
  assert.deepEqual(encrypted.iv.subarray(0, 4), Buffer.from([127, 0, 0, 1]));
  assert.equal(encrypted.iv[4], 0);
  assert.deepEqual(encrypted.iv.subarray(5, 12), encrypted.packet.subarray(0x0d, 0x14));
  assert.equal(encrypted.plaintext.length, 0x30);
  assert.deepEqual(encrypted.plaintext.subarray(0, payload.length), payload);

  // Throws for wrong first candidate IP, succeeds with matching source IP.
  const decrypted = decryptType2Reply(encrypted.packet, key, ["192.168.1.108", "127.0.0.1"]);
  assert.equal(decrypted.ivIp, "127.0.0.1");
  assert.deepEqual(decrypted.plaintext, encrypted.plaintext);

  // Outbound reply IV uses the victim LAN IPv4 first.
  const outbound = makeType2Packet(payload, key, "192.168.1.108", seq, 0x00);
  const outboundDecrypted = decryptType2Reply(outbound.packet, key, ["192.168.1.108", "127.0.0.1"]);
  assert.equal(outboundDecrypted.ivIp, "192.168.1.108");

  // Non-zero byte05 participates in IV byte 4.
  const withByte05 = makeType2Packet(payload, key, "127.0.0.1", seq, 0x5a);
  assert.equal(withByte05.iv[4], 0x5a);
  assert.equal(withByte05.packet[5], 0x5a);
  assert.deepEqual(decryptType2Reply(withByte05.packet, key, ["127.0.0.1"]).plaintext, withByte05.plaintext);

  // Padding is 0xFF to a 16-byte multiple.
  const unpadded = Buffer.from([1, 2, 3]);
  const padded = makeType2Packet(unpadded, key, "127.0.0.1", 1n);
  assert.equal(padded.plaintext.length, 16);
  assert.deepEqual(padded.plaintext.subarray(0, 3), unpadded);
  assert.deepEqual(padded.plaintext.subarray(3), Buffer.alloc(13, 0xff));
});

test("type-0 UDP :30000 query has exact 0x369 geometry and fixed-key crypto", () => {
  const nonce = Buffer.from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
  const seq = 0x1122334455667788n;
  const query = buildType0Query("192.168.1.255", seq, nonce);
  assert.equal(query.packet.length, 0x369);
  assert.equal(query.packet[0], 0);
  assert.equal(query.packet.readUInt32BE(1), 0x23a);
  assert.equal(query.packet[0x23f], 1);
  assert.equal(query.packet[0x240], 1);
  assert.equal(query.packet.readBigUInt64BE(0x241), seq);
  assert.deepEqual(query.packet.subarray(0x249, 0x259), nonce);
  assert.deepEqual(query.packet.subarray(0x259, 0x269), query.tag);
  assert.deepEqual(query.packet.subarray(0x269, 0x369), query.ciphertext);
  assert.equal(query.keyReq.length, 16);
  assert.equal(query.iv.length, 12);
  assert.deepEqual(query.iv.subarray(0, 4), Buffer.from([192, 168, 1, 255]));
  assert.equal(query.iv.readBigUInt64BE(4), seq);
  assert.equal(K_FIXED.length, 16);
});

test("browse reply tail extraction at 0x4f7..0x517 derives documented K_pia", () => {
  const tail = Buffer.from("f9bdae7aca1ad184d00e891b8c8ffd3f000102030405060708090a0b0c0d0e0f", "hex");
  const reply = Buffer.alloc(0x551, 0xaa);
  tail.copy(reply, 0x4f7);
  const derived = deriveKPiaFromBrowseReply(reply);
  assert.deepEqual(derived.tail, tail);
  assert.equal(derived.kPia.toString("hex"), "dee89d0061ba8bb69f812b5aa4a60b42");
  assert.throws(() => deriveKPiaFromBrowseReply(Buffer.alloc(0x550)), /0x551/);
});

test("browse reply host connection info parses IPv4/port/dest field at 0x1b4..0x1c2", () => {
  const reply = Buffer.alloc(0x551);
  reply.writeUInt32BE(0xc0a8016c, 0x1b4);
  reply.writeUInt16BE(0xc001, 0x1b8);
  reply.writeBigUInt64BE(0xc0a8016c0000c001n, 0x1ba);
  assert.deepEqual(parseBrowseHostConnectionInfo(reply), {
    ipv4U32: 0xc0a8016c,
    port: 0xc001,
    field: 0x016cc001,
    connectionId: 0xc0a8016c0000c001n
  });
  assert.equal(parseBrowseHostConnectionInfo(Buffer.alloc(0x551)), null);
  assert.equal(parseBrowseHostConnectionInfo(Buffer.alloc(0x550)), null);
});

test("LAN type-3 request body field and reply parsing", () => {
  const payload = buildType3Request("192.168.1.108", 0xc000);
  assert.equal(payload.length, 0x28);
  assert.equal(payload.readUInt16BE(1), 0x10);
  assert.equal(payload.readUInt16BE(0x13), 0x4400);
  assert.equal(payload[0x18], 3);
  assert.equal(payload.readUInt32BE(0x24), 0x016cc000);
  assert.equal(buildType3Request("192.168.1.108", 0xc003).readUInt32BE(0x24), 0x016cc003);

  const body = Buffer.alloc(0x56);
  body[0] = 4;
  body.writeBigUInt64BE(0xc0a8016c0000c000n, 0x16);
  body.writeUInt32BE(0x18083206, 0x1e);
  body.writeUInt32BE(0x016cc000, 0x22);
  const message = Buffer.concat([protoHeader(body.length, 0x4400), body]);
  const parsed = parseType3ReplyPlaintext(message);
  assert.deepEqual(parsed, { w20: 0xc0a8016c0000c000n, w28: 0x18083206, w2c: 0x016cc000 });
  assert.equal(parseType3ReplyPlaintext(message.subarray(0, 0x18 + 0x25)), null);
});

test("ApplicationErrorArg default Hello World! produces the six documented qword stores", () => {
  const { arg, stores } = buildApplicationErrorArg("Hello World!");
  assert.equal(arg.length, APPLICATION_ERROR_ARG_SIZE);
  assert.equal(arg[0], 2);
  assert.equal(arg[1], 1);
  assert.equal(arg.readUInt32LE(8), 1);
  assert.equal(arg.subarray(0x0c, 0x14).toString("ascii"), "en-US\0\0\0");
  assert.equal(arg.subarray(0x14, 0x14 + 13).toString("ascii"), "Hello World!\0");
  assert.equal(arg.subarray(0x814, 0x814 + 13).toString("ascii"), "Hello World!\0");

  assert.deepEqual(stores, [
    { offset: 0x000, value: 0x0000000000000102n },
    { offset: 0x008, value: 0x552d6e6500000001n },
    { offset: 0x010, value: 0x6c6c654800000053n },
    { offset: 0x018, value: 0x21646c726f57206fn },
    { offset: 0x810, value: 0x6c6c654800000000n },
    { offset: 0x818, value: 0x21646c726f57206fn }
  ]);
  assert.equal(stores.length, 6);
});

test("ApplicationErrorArg text validation and store-count helpers", () => {
  const short = buildApplicationErrorArg("Hi");
  assert.equal(short.arg.subarray(0x14, 0x17).toString("ascii"), "Hi\0");
  assert.equal(short.arg.subarray(0x814, 0x817).toString("ascii"), "Hi\0");
  assert.equal(short.stores.length, 4);

  assert.equal(requiredStoreCountForTextLength(12), 6);
  assert.equal(requiredStoreCountForTextLength(28), 10);

  assert.equal(MAX_APPLICATION_ERROR_TEXT, 0x7f0);
  assert.throws(() => validateAsciiText("A".repeat(MAX_APPLICATION_ERROR_TEXT + 1)), /0x7f0/);
  assert.throws(() => validateAsciiText("caf\u00e9"), /ASCII/);
  assert.throws(() => validateAsciiText("bad\0text"), /ASCII/);
  assert.doesNotThrow(() => validateAsciiText("line1\nline2\ttab"));
});
