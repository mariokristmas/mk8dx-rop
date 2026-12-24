import * as assert from "node:assert/strict";
import { test } from "node:test";
import { V401_L3_BODY_LEN, V401_MAIN_OFFSETS, V401_PROFILE } from "../../../src/versions/v401/profile.ts";

test("v4.0.1 profile carries documented offsets, leak fingerprint and features", () => {
  assert.equal(V401_PROFILE.arch, "aarch64");
  assert.equal(V401_PROFILE.id, "4.0.1");
  assert.equal(V401_PROFILE.chain, "v400-l3-rop");
  assert.equal(V401_PROFILE.piaBanner, "SDK MW+Nintendo+Pia-5_9_6");
  assert.equal(V401_PROFILE.mainHashes.compressedExefsSha256Prefix, "92edeef4");
  assert.equal(V401_PROFILE.sdkBaseFromMain, 0x1a4e000);
  assert.equal(V401_PROFILE.sdkShowApplicationError, 0x11a770);
  assert.equal(V401_PROFILE.offsets.showApplicationError, 0x1b68770);
  assert.equal(V401_PROFILE.sdkBaseFromMain + V401_PROFILE.sdkShowApplicationError, 0x1b68770);

  assert.equal(V401_L3_BODY_LEN, 0x3fc);
  assert.equal(V401_MAIN_OFFSETS.stationAddressVptr, 0x12d8620);
  assert.equal(V401_MAIN_OFFSETS.fakeVptrV, 0x12dde40);
  assert.equal(V401_MAIN_OFFSETS.invoker, 0xb4aa1c);
  assert.equal(V401_MAIN_OFFSETS.pivotMovSpX1, 0x1deac9c);
  assert.equal(V401_MAIN_OFFSETS.popG1, 0x1c40);
  assert.equal(V401_MAIN_OFFSETS.popG2, 0x10cc);
  assert.equal(V401_MAIN_OFFSETS.callG3, 0x6c6994);
  assert.equal(V401_MAIN_OFFSETS.storeX1, 0x75bf0);
  assert.equal(V401_MAIN_OFFSETS.writeGadget, 0x90bd78);
  assert.equal(V401_MAIN_OFFSETS.parkLoop, 0x69b684);
  assert.equal(V401_MAIN_OFFSETS.longjmp, 0x1df5c64);
  assert.equal(V401_MAIN_OFFSETS.scratch, 0x12a0000);

  assert.equal(V401_PROFILE.leak.vptrLow12, 0x620);
  assert.equal(V401_PROFILE.leak.mainBaseAlignMask, 0xfff);
  assert.equal(V401_MAIN_OFFSETS.stationAddressVptr & 0xfff, V401_PROFILE.leak.vptrLow12);
  assert.equal(V401_MAIN_OFFSETS.stationAddressVptr & V401_PROFILE.leak.mainBaseAlignMask, V401_PROFILE.leak.vptrLow12);
  assert.equal(V401_PROFILE.features.plaintextType1Accepted, false);
  assert.equal(V401_PROFILE.features.requiresEncryptedType2, true);
  assert.equal(V401_PROFILE.features.l3FirstPathMaxBodyLen, V401_L3_BODY_LEN);
});
