import * as assert from "node:assert/strict";
import { test } from "node:test";
import { V304_CHAIN, V304_MAIN_OFFSETS, V304_PROFILE } from "../../../src/versions/index.ts";

test("v3.0.4 profile carries documented offsets and invariants", () => {
  assert.equal(V304_PROFILE.arch, "aarch64");
  assert.equal(V304_PROFILE.id, "3.0.4");
  assert.equal(V304_PROFILE.chain, "v304-b1-rop");
  assert.equal(V304_PROFILE.piaBanner, "SDK MW+Nintendo+Pia-5_9_0");
  assert.equal(V304_PROFILE.mainHashes.compressedExefsSha256Prefix, "1bfbd1df");
  assert.equal(V304_PROFILE.sdkBaseFromMain, 0x1a49000);
  assert.equal(V304_PROFILE.sdkShowApplicationError, 0x11a770);
  assert.equal(V304_PROFILE.offsets.showApplicationError, 0x1b63770);
  assert.equal(V304_PROFILE.sdkBaseFromMain + V304_PROFILE.sdkShowApplicationError, 0x1b63770);

  assert.equal(V304_MAIN_OFFSETS.stationAddressVptr, 0x12d3560);
  assert.equal(V304_MAIN_OFFSETS.fakeVptrV, 0x12d8270);
  assert.equal(V304_MAIN_OFFSETS.invoker, 0xb45fdc);
  assert.equal(V304_MAIN_OFFSETS.pivotMovSpX1, 0x1de5c9c);
  assert.equal(V304_MAIN_OFFSETS.popG1, 0x1c40);
  assert.equal(V304_MAIN_OFFSETS.popG2, 0x10cc);
  assert.equal(V304_MAIN_OFFSETS.callG3, 0x6d3738);
  assert.equal(V304_MAIN_OFFSETS.storeX1, 0x74dbc);
  assert.equal(V304_MAIN_OFFSETS.writeGadget, 0x91803c);
  assert.equal(V304_MAIN_OFFSETS.parkLoop, 0x6a8428);
  assert.equal(V304_MAIN_OFFSETS.longjmp, 0x1df0c64);
  assert.equal(V304_MAIN_OFFSETS.scratch, 0x129b000);
  assert.equal(V304_MAIN_OFFSETS.storeX20, 0x73c40);
  assert.equal(V304_MAIN_OFFSETS.parkRet, 0x926ba4);
  assert.equal(V304_MAIN_OFFSETS.l5EchoFunction, 0x9b251c);
  assert.equal(V304_MAIN_OFFSETS.b1Type6Handler, 0x96d7b0);
  assert.equal(V304_MAIN_OFFSETS.b1Read, 0x979200);
  assert.equal(V304_MAIN_OFFSETS.b1Epilogue, 0x96d938);
  assert.equal(V304_MAIN_OFFSETS.call2, 0x6c7f54);

  assert.equal(V304_PROFILE.offsets.stationAddressVptr & 0xfff, 0x560);
  assert.equal(V304_PROFILE.leak.vptrLow12, 0x560);
  assert.equal(V304_PROFILE.leak.mainBaseAlignMask, 0xfff);
  assert.equal(
    V304_PROFILE.offsets.stationAddressVptr & V304_PROFILE.leak.mainBaseAlignMask,
    V304_PROFILE.leak.vptrLow12
  );
  assert.equal(V304_PROFILE.features.plaintextType1Accepted, true);
  assert.equal(V304_PROFILE.features.requiresEncryptedType2, false);
  assert.equal(V304_PROFILE.features.l3FirstPathMaxBodyLen, null);

  // v3.0.4 B-1 / L-5 geometry invariants.
  assert.equal(V304_CHAIN.creationCount, 13);
  assert.equal(V304_CHAIN.stationTargetN, 14);
  assert.equal(V304_CHAIN.b1MaxStores, 13);
  assert.equal(
    V304_CHAIN.b1MaxStores,
    Math.floor(
      (V304_CHAIN.b1MaxInnerLen - (V304_CHAIN.b1PayloadUBase + V304_CHAIN.b1CallFrameSize)) /
        V304_CHAIN.b1StoreFrameSize
    )
  );
  assert.equal(V304_CHAIN.b1InnerLenBase, V304_CHAIN.b1PayloadUBase + V304_CHAIN.b1CallFrameSize);
  assert.equal(
    V304_CHAIN.echoRawLen,
    V304_CHAIN.outerHeaderLen +
      V304_CHAIN.echoTargetBodyOffset +
      V304_CHAIN.protoHeaderLen +
      V304_CHAIN.echoTargetBodyLen
  );
});
