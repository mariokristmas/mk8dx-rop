/**
 * MK8DX v4.0.0 / Pia 5.9.6 profile.
 *
 * Chain-relevant Pia/LAN code is instruction-identical to v4.0.1; only data
 * layout/GOT offsets and code placement shift (see
 * analysis/agent309_v400_chain_2026-12-23.md). sdk/subsdk0/rtld are
 * byte-identical; main padded size is 0x1369000 so
 * sdk_base = main + 0x1a4f000 and ShowApplicationError = main + 0x1b69770.
 */

import type { MainOffsets, VersionProfile } from "../types.ts";

export const V400_L3_BODY_LEN = 0x3fc;

export const V400_MAIN_OFFSETS: MainOffsets = {
  stationAddressVptr: 0x12d9580,
  fakeVptrV: 0x12de2a0,
  invoker: 0xb4a67c,
  pivotMovSpX1: 0x1debc9c,
  popG1: 0x1c40,
  popG2: 0x10cc,
  callG3: 0x6d7020,
  storeX1: 0x75be8,
  writeGadget: 0x91c244,
  blockWrite32: 0x71d28,
  callTrampoline: 0x1144c,
  writeGadget18: 0x7f7744,
  showErrorResult: 0x1b6451c,
  showApplicationError: 0x1b69770,
  parkLoop: 0x6abd10,
  longjmp: 0x1df6c64,
  scratch: 0x12a1000
};

export const V400_PROFILE: VersionProfile = {
  arch: "aarch64",
  id: "4.0.0",
  aliases: ["v400", "400", "v4.0.0"],
  displayName: "MK8DX 4.0.0 / Pia 5.9.6",
  titleId: "0100152000022000",
  updateTitleId: "0100152000022800",
  piaBanner: "SDK MW+Nintendo+Pia-5_9_6",
  mainHashes: {
    compressedExefsSha256Prefix: "16d27dc5",
    unpackedSha256Prefix: "881e8f38"
  },
  sdkBaseFromMain: 0x1a4f000,
  sdkShowApplicationError: 0x11a770,
  chain: "v400-l3-rop",
  features: {
    plaintextType1Accepted: false,
    requiresEncryptedType2: true,
    l3FirstPathMaxBodyLen: V400_L3_BODY_LEN
  },
  leak: {
    vptrLow12: 0x580,
    mainBaseAlignMask: 0xfff
  },
  offsets: V400_MAIN_OFFSETS
};
