import * as assert from "node:assert/strict";
import { test } from "node:test";
import { V400_L3_BODY_LEN, V400_MAIN_OFFSETS, V400_PROFILE, V401_MAIN_OFFSETS } from "../../../src/versions/index.ts";

test("v4.0.0 profile carries documented Pia 5.9.6 metadata and shifted offsets", () => {
  assert.equal(V400_PROFILE.arch, "aarch64");
  assert.equal(V400_PROFILE.id, "4.0.0");
  assert.equal(V400_PROFILE.chain, "v400-l3-rop");
  assert.equal(V400_PROFILE.piaBanner, "SDK MW+Nintendo+Pia-5_9_6");
  assert.equal(V400_PROFILE.mainHashes.compressedExefsSha256Prefix, "16d27dc5");
  assert.equal(V400_PROFILE.mainHashes.unpackedSha256Prefix, "881e8f38");
  assert.equal(V400_PROFILE.sdkBaseFromMain, 0x1a4f000);
  assert.equal(V400_PROFILE.sdkShowApplicationError, 0x11a770);
  assert.equal(V400_PROFILE.offsets.showApplicationError, 0x1b69770);
  assert.equal(V400_PROFILE.sdkBaseFromMain + V400_PROFILE.sdkShowApplicationError, 0x1b69770);

  assert.equal(V400_L3_BODY_LEN, 0x3fc);
  assert.equal(V400_MAIN_OFFSETS.stationAddressVptr, 0x12d9580);
  assert.equal(V400_MAIN_OFFSETS.fakeVptrV, 0x12de2a0);
  assert.equal(V400_MAIN_OFFSETS.invoker, 0xb4a67c);
  assert.equal(V400_MAIN_OFFSETS.pivotMovSpX1, 0x1debc9c);
  assert.equal(V400_MAIN_OFFSETS.popG1, 0x1c40);
  assert.equal(V400_MAIN_OFFSETS.popG2, 0x10cc);
  assert.equal(V400_MAIN_OFFSETS.callG3, 0x6d7020);
  assert.equal(V400_MAIN_OFFSETS.storeX1, 0x75be8);
  assert.equal(V400_MAIN_OFFSETS.writeGadget, 0x91c244);
  assert.equal(V400_MAIN_OFFSETS.parkLoop, 0x6abd10);
  assert.equal(V400_MAIN_OFFSETS.longjmp, 0x1df6c64);
  assert.equal(V400_MAIN_OFFSETS.scratch, 0x12a1000);

  assert.equal(V400_PROFILE.leak.vptrLow12, 0x580);
  assert.equal(V400_PROFILE.leak.mainBaseAlignMask, 0xfff);
  assert.equal(V400_MAIN_OFFSETS.stationAddressVptr & 0xfff, 0x580);
  assert.equal(V400_MAIN_OFFSETS.stationAddressVptr & V400_PROFILE.leak.mainBaseAlignMask, V400_PROFILE.leak.vptrLow12);
  assert.equal(V400_PROFILE.features.plaintextType1Accepted, false);
  assert.equal(V400_PROFILE.features.requiresEncryptedType2, true);
  assert.equal(V400_PROFILE.features.l3FirstPathMaxBodyLen, 0x3fc);
});

test("v4.0.0 offsets differ from v4.0.1 where data layout shifted", () => {
  assert.equal(V400_MAIN_OFFSETS.stationAddressVptr, V401_MAIN_OFFSETS.stationAddressVptr + 0xf60);
  assert.notEqual(V400_MAIN_OFFSETS.fakeVptrV, V401_MAIN_OFFSETS.fakeVptrV);
  assert.notEqual(V400_MAIN_OFFSETS.pivotMovSpX1, V401_MAIN_OFFSETS.pivotMovSpX1);
  assert.notEqual(V400_MAIN_OFFSETS.callG3, V401_MAIN_OFFSETS.callG3);
  assert.notEqual(V400_MAIN_OFFSETS.storeX1, V401_MAIN_OFFSETS.storeX1);
  assert.notEqual(V400_MAIN_OFFSETS.showApplicationError, V401_MAIN_OFFSETS.showApplicationError);
  assert.notEqual(V400_MAIN_OFFSETS.parkLoop, V401_MAIN_OFFSETS.parkLoop);
  assert.notEqual(V400_MAIN_OFFSETS.scratch, V401_MAIN_OFFSETS.scratch);
  assert.equal(V400_MAIN_OFFSETS.popG1, V401_MAIN_OFFSETS.popG1);
  assert.equal(V400_MAIN_OFFSETS.popG2, V401_MAIN_OFFSETS.popG2);
  assert.notEqual(V400_PROFILE.sdkBaseFromMain, 0x1a4e000);
});
