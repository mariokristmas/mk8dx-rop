/**
 * Version/profile types for MK8DX LAN exploit chain profiles.
 *
 * Shared protocol/crypto code lives in `src/core/`; version-specific profile
 * and chain code lives in `src/versions/<id>/`.
 */

export type VersionId = "3.0.4" | "3.0.5" | "4.0.0" | "4.0.1";

/** CLI selector: a concrete profile id or the live-probing `auto` mode. */
export type VersionSelector = VersionId | "auto";

export type ChainKind = "v304-b1-rop" | "v400-l3-rop";

export interface MainOffsets {
  /** StationAddress vtable pointer used by the main-base leak. */
  stationAddressVptr: number;
  /** L-3 fake-vptr target V = ProcessUpdateMeshJob vtable - 8. */
  fakeVptrV: number;
  /** [V+0x20] invoker function pointer (documentation/validation). */
  invoker: number;
  /** SDK pivot gadget (`mov sp, x1; ...`) main-relative. */
  pivotMovSpX1: number;
  /** ROP pop gadgets / call gadget / store gadget / targets. */
  popG1: number;
  popG2: number;
  callG3: number;
  storeX1: number;
  showApplicationError: number;
  parkLoop: number;
  /** Zero-initialised data scratch for ApplicationErrorArg. */
  scratch: number;
  /** Optional additional profile data (v3.0.4 B-1 chain, diagnostics; v4 clean-display gadgets). */
  writeGadget?: number;
  /** Clean 12-byte block write gadget (agent313): ldr x8,[x0,#0x90]; ... str w9,[x8,#0x30]...; ret */
  blockWrite32?: number;
  /** Clean call trampoline (agent313): ldp x8,x0,[x19,#0x10]; blr x8; ... invoker-frame epilogue */
  callTrampoline?: number;
  /** Clean 1-qword write gadget: ldr x8,[x0,#0x18]; ldr x9,[x1]; str x9,[x8]; ret */
  writeGadget18?: number;
  /** Numeric ShowError(Result) (sdk+0x11a51c). */
  showErrorResult?: number;
  longjmp?: number;
  storeX20?: number;
  parkRet?: number;
  l5EchoFunction?: number;
  b1Type6Handler?: number;
  b1Read?: number;
  b1Epilogue?: number;
  call2?: number;
}

export interface VersionFeatures {
  /** v3.0.4 accepts plaintext Pia type-1; v4.0.1 rejects it. */
  plaintextType1Accepted: boolean;
  /** The validated v4.0.1 chain requires encrypted type-2 packets. */
  requiresEncryptedType2: boolean;
  /** v4.0.1 L-3 first-path body length cap (null = no upper gate on v3.0.4). */
  l3FirstPathMaxBodyLen: number | null;
}

export interface VersionProfile {
  arch: "aarch64";
  id: VersionId;
  aliases: readonly string[];
  displayName: string;
  titleId: "0100152000022000";
  updateTitleId: "0100152000022800";
  piaBanner: string;
  mainHashes: {
    compressedExefsSha256Prefix?: string;
    unpackedSha256Prefix?: string;
  };
  /** sdk_base = main_base + sdkBaseFromMain. */
  sdkBaseFromMain: number;
  /** ShowApplicationError offset relative to sdk_base. */
  sdkShowApplicationError: number;
  chain: ChainKind;
  features: VersionFeatures;
  /** Main-base leak fingerprint (vptr mod 0x1000) and alignment mask. */
  leak: {
    vptrLow12: number;
    mainBaseAlignMask: number;
  };
  offsets: MainOffsets;
}

export interface ProfileOverrideInput {
  scratchOffset?: bigint;
  sdkDelta?: bigint;
}
