import * as assert from "node:assert/strict";
import { test } from "node:test";
import { V304_MAIN_OFFSETS, V305_CHAIN, V305_MAIN_OFFSETS, V305_PROFILE } from "../../../src/versions/index.ts";

test("v3.0.5 profile carries documented Pia 5.9.0 metadata and shifted offsets", () => {
  assert.equal(V305_PROFILE.arch, "aarch64");
  assert.equal(V305_PROFILE.id, "3.0.5");
  assert.equal(V305_PROFILE.chain, "v304-b1-rop");
  assert.equal(V305_PROFILE.piaBanner, "SDK MW+Nintendo+Pia-5_9_0");
  assert.equal(V305_PROFILE.mainHashes.compressedExefsSha256Prefix, "e848e7dc");
  assert.equal(V305_PROFILE.mainHashes.unpackedSha256Prefix, "26d9f976");
  assert.equal(V305_PROFILE.sdkBaseFromMain, 0x1a49000);
  assert.equal(V305_PROFILE.sdkShowApplicationError, 0x11a770);
  assert.equal(V305_PROFILE.offsets.showApplicationError, 0x1b63770);
  assert.equal(V305_PROFILE.sdkBaseFromMain + V305_PROFILE.sdkShowApplicationError, 0x1b63770);

  assert.equal(V305_PROFILE.offsets.stationAddressVptr, 0x12d3560);
  assert.equal(V305_PROFILE.offsets.fakeVptrV, 0x12d8270);
  assert.equal(V305_PROFILE.offsets.invoker, 0xb45ff4);
  assert.equal(V305_PROFILE.offsets.pivotMovSpX1, 0x1de5c9c);
  assert.equal(V305_PROFILE.offsets.popG1, 0x1c40);
  assert.equal(V305_PROFILE.offsets.popG2, 0x10cc);
  assert.equal(V305_PROFILE.offsets.callG3, 0x6d3750);
  assert.equal(V305_PROFILE.offsets.storeX1, 0x74dbc);
  assert.equal(V305_PROFILE.offsets.writeGadget, 0x918054);
  assert.equal(V305_PROFILE.offsets.parkLoop, 0x6a8440);
  assert.equal(V305_PROFILE.offsets.longjmp, 0x1df0c64);
  assert.equal(V305_PROFILE.offsets.scratch, 0x129b000);
  assert.equal(V305_PROFILE.offsets.storeX20, 0x73c40);
  assert.equal(V305_PROFILE.offsets.parkRet, 0x926bbc);
  assert.equal(V305_PROFILE.offsets.l5EchoFunction, 0x9b2534);
  assert.equal(V305_PROFILE.offsets.b1Type6Handler, 0x96d7c8);
  assert.equal(V305_PROFILE.offsets.b1Read, 0x979218);
  assert.equal(V305_PROFILE.offsets.b1Epilogue, 0x96d950);
  assert.equal(V305_PROFILE.offsets.call2, 0x6c7f6c);

  assert.equal(V305_PROFILE.leak.vptrLow12, 0x560);
  assert.equal(V305_PROFILE.leak.mainBaseAlignMask, 0xfff);
  assert.equal(V305_PROFILE.offsets.stationAddressVptr & 0xfff, 0x560);
  assert.equal(V305_PROFILE.features.plaintextType1Accepted, true);
  assert.equal(V305_PROFILE.features.requiresEncryptedType2, false);
  assert.equal(V305_PROFILE.features.l3FirstPathMaxBodyLen, null);

  assert.equal(V305_CHAIN.b1MaxStores, 13);
  assert.equal(V305_CHAIN.echoRawLen, 0x5c0);
});

test("v3.0.5 shifted offsets differ from v3.0.4 where expected", () => {
  assert.equal(V305_MAIN_OFFSETS.callG3, V304_MAIN_OFFSETS.callG3 + 0x18);
  assert.equal(V305_MAIN_OFFSETS.parkRet, V304_MAIN_OFFSETS.parkRet! + 0x18);
  assert.equal(V305_MAIN_OFFSETS.parkLoop, V304_MAIN_OFFSETS.parkLoop + 0x18);
  assert.equal(V305_MAIN_OFFSETS.l5EchoFunction, V304_MAIN_OFFSETS.l5EchoFunction! + 0x18);
  assert.equal(V305_MAIN_OFFSETS.b1Type6Handler, V304_MAIN_OFFSETS.b1Type6Handler! + 0x18);
  assert.equal(V305_MAIN_OFFSETS.b1Read, V304_MAIN_OFFSETS.b1Read! + 0x18);
  assert.equal(V305_MAIN_OFFSETS.b1Epilogue, V304_MAIN_OFFSETS.b1Epilogue! + 0x18);
  assert.equal(V305_MAIN_OFFSETS.call2, V304_MAIN_OFFSETS.call2! + 0x18);
  assert.equal(V305_MAIN_OFFSETS.invoker, V304_MAIN_OFFSETS.invoker + 0x18);
  assert.equal(V305_MAIN_OFFSETS.writeGadget, V304_MAIN_OFFSETS.writeGadget! + 0x18);

  // Unshifted data/gadget/SDK offsets match v3.0.4.
  assert.equal(V305_MAIN_OFFSETS.stationAddressVptr, V304_MAIN_OFFSETS.stationAddressVptr);
  assert.equal(V305_MAIN_OFFSETS.fakeVptrV, V304_MAIN_OFFSETS.fakeVptrV);
  assert.equal(V305_MAIN_OFFSETS.storeX20, V304_MAIN_OFFSETS.storeX20);
  assert.equal(V305_MAIN_OFFSETS.storeX1, V304_MAIN_OFFSETS.storeX1);
  assert.equal(V305_MAIN_OFFSETS.scratch, V304_MAIN_OFFSETS.scratch);
  assert.equal(V305_MAIN_OFFSETS.showApplicationError, V304_MAIN_OFFSETS.showApplicationError);
});
