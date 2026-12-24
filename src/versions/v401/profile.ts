/**
 * MK8DX v4.0.1 / Pia 5.9.6 profile.
 *
 * Addresses are main-relative offsets for the v4.0.1 main NSO (dynamically
 * matched against Ryujinx 1.4.0 in the lab root). The sdk/subsdk0/rtld
 * modules are byte-identical to v3.0.4; main padded size is 0x1368000 so
 * sdk_base = main_base + 0x1a4e000 and ShowApplicationError is
 * sdk+0x11a770 = main+0x1b68770.
 */

import type { MainOffsets, VersionProfile } from "../types.ts";
import { V400_L3_BODY_LEN } from "../v400/profile.ts";

export const V401_L3_BODY_LEN = V400_L3_BODY_LEN;

export const V401_MAIN_OFFSETS: MainOffsets = {
  stationAddressVptr: 0x12d8620,
  fakeVptrV: 0x12dde40,
  invoker: 0xb4aa1c,
  pivotMovSpX1: 0x1deac9c,
  popG1: 0x1c40,
  popG2: 0x10cc,
  callG3: 0x6c6994,
  storeX1: 0x75bf0,
  writeGadget: 0x90bd78,
  blockWrite32: 0x71d30,
  callTrampoline: 0x11454,
  writeGadget18: 0x7e70b8,
  showErrorResult: 0x1b6351c,
  showApplicationError: 0x1b68770,
  parkLoop: 0x69b684,
  longjmp: 0x1df5c64,
  scratch: 0x12a0000
};

export const V401_PROFILE: VersionProfile = {
  arch: "aarch64",
  id: "4.0.1",
  aliases: ["v401", "401", "v4.0.1"],
  displayName: "MK8DX 4.0.1 / Pia 5.9.6",
  titleId: "0100152000022000",
  updateTitleId: "0100152000022800",
  piaBanner: "SDK MW+Nintendo+Pia-5_9_6",
  mainHashes: {
    compressedExefsSha256Prefix: "92edeef4"
  },
  sdkBaseFromMain: 0x1a4e000,
  sdkShowApplicationError: 0x11a770,
  chain: "v400-l3-rop",
  features: {
    plaintextType1Accepted: false,
    requiresEncryptedType2: true,
    l3FirstPathMaxBodyLen: V401_L3_BODY_LEN
  },
  leak: {
    vptrLow12: 0x620,
    mainBaseAlignMask: 0xfff
  },
  offsets: V401_MAIN_OFFSETS
};
