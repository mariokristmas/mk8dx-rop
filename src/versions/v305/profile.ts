/**
 * MK8DX v3.0.5 / Pia 5.9.0 profile.
 *
 * v3.0.5 is byte-identical to v3.0.4 in all Pia/LAN code except for two
 * inserted game-code blocks: addresses >= main+0x3b9ec4 shift by +0x18
 * (see analysis/agent308_v305_chain_2026-12-23.md). The v3 B-1 chain now
 * uses only unchanged SDK/early-main gadgets (sdk+0x39a068 call,
 * sdk+0x23794 park), making its payload byte-identical to v3.0.4 for the same
 * main_base/text; the shifted offsets below remain factual diagnostics.
 * sdk/subsdk0/rtld are byte-identical to v3.0.4, so
 * sdk_base = main + 0x1a49000 and ShowApplicationError = main + 0x1b63770.
 */

import type { MainOffsets, VersionProfile } from "../types.ts";

/** v3.0.5 reuses v3.0.4 B-1 / direct-echo geometry unchanged. */
export { V304_CHAIN as V305_CHAIN } from "../v304/profile.ts";

export const V305_MAIN_OFFSETS: MainOffsets = {
  stationAddressVptr: 0x12d3560,
  fakeVptrV: 0x12d8270,
  invoker: 0xb45ff4,
  pivotMovSpX1: 0x1de5c9c,
  popG1: 0x1c40,
  popG2: 0x10cc,
  callG3: 0x6d3750,
  storeX1: 0x74dbc,
  writeGadget: 0x918054,
  showApplicationError: 0x1b63770,
  parkLoop: 0x6a8440,
  longjmp: 0x1df0c64,
  scratch: 0x129b000,
  storeX20: 0x73c40,
  parkRet: 0x926bbc,
  l5EchoFunction: 0x9b2534,
  b1Type6Handler: 0x96d7c8,
  b1Read: 0x979218,
  b1Epilogue: 0x96d950,
  call2: 0x6c7f6c
};

export const V305_PROFILE: VersionProfile = {
  arch: "aarch64",
  id: "3.0.5",
  aliases: ["v305", "305", "v3.0.5"],
  displayName: "MK8DX 3.0.5 / Pia 5.9.0",
  titleId: "0100152000022000",
  updateTitleId: "0100152000022800",
  piaBanner: "SDK MW+Nintendo+Pia-5_9_0",
  mainHashes: {
    compressedExefsSha256Prefix: "e848e7dc",
    unpackedSha256Prefix: "26d9f976"
  },
  sdkBaseFromMain: 0x1a49000,
  sdkShowApplicationError: 0x11a770,
  chain: "v304-b1-rop",
  features: {
    plaintextType1Accepted: true,
    requiresEncryptedType2: false,
    l3FirstPathMaxBodyLen: null
  },
  leak: {
    vptrLow12: 0x560,
    mainBaseAlignMask: 0xfff
  },
  offsets: V305_MAIN_OFFSETS
};
