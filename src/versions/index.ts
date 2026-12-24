/**
 * Version profile registry and resolution helpers.
 */

import { SWITCH2_COMPAT_MAIN_BASE_LOW16, SWITCH2_COMPAT_MODULE_BYTES } from "../core/constants.ts";
import { V304_PROFILE } from "./v304/profile.ts";
import { V305_PROFILE } from "./v305/profile.ts";
import { V400_PROFILE } from "./v400/profile.ts";
import { V401_PROFILE } from "./v401/profile.ts";
import type { ProfileOverrideInput, VersionId, VersionProfile, VersionSelector } from "./types.ts";

/** Default `--version` selector: live auto-detection (users can still pass an explicit profile). */
export const DEFAULT_VERSION_SELECTOR: VersionSelector = "auto";

export const VERSION_PROFILES: readonly VersionProfile[] = [V304_PROFILE, V305_PROFILE, V400_PROFILE, V401_PROFILE];

export function getVersionProfile(id: VersionId): VersionProfile {
  const profile = VERSION_PROFILES.find((entry) => entry.id === id);
  if (!profile) {
    throw new Error(`Unknown version profile id ${JSON.stringify(id)}`);
  }
  return profile;
}

/**
 * Resolve a user-supplied concrete version id or alias.
 *
 * `auto` is a selector handled by `resolveVersionSelector` / `runExploitAuto`,
 * not a concrete profile.
 */
export function resolveVersionProfile(input: string): VersionProfile {
  const normalized = input.trim().toLowerCase();
  if (normalized === "auto") {
    throw new Error(
      `"auto" is a version selector, not a concrete version profile; use resolveVersionSelector() ` +
        "and --version auto to select a profile from live probing and leak fingerprints."
    );
  }
  const profile = VERSION_PROFILES.find((entry) => entry.id === normalized || entry.aliases.includes(normalized));
  if (!profile) {
    const supported = VERSION_PROFILES.map((entry) => `${entry.id} (${entry.aliases.join(", ")})`).join("; ");
    throw new Error(
      `Unknown version profile ${JSON.stringify(input)}. Supported profiles: ${supported}. ` +
        "Pass --version 3.0.4, --version 3.0.5, --version 4.0.0, --version 4.0.1 or --version auto."
    );
  }
  return profile;
}

export function resolveVersionId(input: string): VersionId {
  return resolveVersionProfile(input).id;
}

/** Resolve a CLI `--version`/`--profile` value, accepting `auto` case-insensitively. */
export function resolveVersionSelector(input: string): VersionSelector {
  const normalized = input.trim().toLowerCase();
  if (normalized === "auto") {
    return "auto";
  }
  return resolveVersionId(input);
}

/**
 * Apply diagnostic CLI overrides (scratch offset and/or sdk_base delta) to a
 * profile without mutating the cached registry entry.
 */
export function applyProfileOverrides(profile: VersionProfile, override: ProfileOverrideInput): VersionProfile {
  if (override.scratchOffset === undefined && override.sdkDelta === undefined) {
    return profile;
  }
  const offsets = { ...profile.offsets };
  let sdkBaseFromMain = profile.sdkBaseFromMain;
  if (override.scratchOffset !== undefined) {
    offsets.scratch = Number(override.scratchOffset);
  }
  if (override.sdkDelta !== undefined) {
    sdkBaseFromMain = Number(override.sdkDelta);
    offsets.showApplicationError = sdkBaseFromMain + profile.sdkShowApplicationError;
  }
  return {
    ...profile,
    sdkBaseFromMain,
    offsets
  };
}

/**
 * Switch 2 BC detection from the leaked main base: the BC rtld adds one
 * CompatibilityParameter page, shifting main_base by 0x1000 relative to the
 * 2 MiB-aligned process base (observed main_base low16 = 0x5000 vs 0x4000 on
 * Switch 1 / Ryujinx native).
 */
export function isSwitch2CompatMainBase(mainBase: bigint): boolean {
  return (mainBase & 0xffffn) === SWITCH2_COMPAT_MAIN_BASE_LOW16;
}

/**
 * Apply the runtime Switch 2 BC sdk_base adjustment after main_base is known.
 */
export function resolveRuntimeProfile(profile: VersionProfile, mainBase: bigint): VersionProfile {
  if (!isSwitch2CompatMainBase(mainBase)) {
    return profile;
  }
  const sdkDelta = BigInt(profile.sdkBaseFromMain) + SWITCH2_COMPAT_MODULE_BYTES;
  return applyProfileOverrides(profile, { sdkDelta });
}

export function formatVersionList(): string {
  const profiles = VERSION_PROFILES.map((profile) => {
    const features = profile.features.plaintextType1Accepted
      ? "plaintext type-1 accepted"
      : "plaintext type-1 rejected";
    return (
      `${profile.id}  ${profile.displayName}  (${profile.piaBanner})\n` +
      `       chain=${profile.chain}  vptr_low12=0x${profile.leak.vptrLow12.toString(16)}  ` +
      `sdk_delta=0x${profile.sdkBaseFromMain.toString(16)}  scratch=0x${profile.offsets.scratch.toString(16)}  ` +
      `showApp=0x${profile.offsets.showApplicationError.toString(16)}  ${features}`
    );
  });
  profiles.push(
    "auto  live fingerprint selection (post-K_pia probe hint + universal encrypted W leak; Chain A only when probe is silent)\n" +
      "       K_pia -> post-K_pia plaintext type-1 probe (v3.0.5 may be silent) -> encrypted type-2 type-3 W leak -> " +
      "probe reply: v3 L-5 fill/direct-echo main-base leak (low12 0x560, no Chain A) -> unified 3.0.4/3.0.5 " +
      "(sends V3-A/V3-B, no N-1/K-1/L-3); probe silent: Chain A raw leak -> vptr low12 0x560 unified " +
      "3.0.4/3.0.5 (V3-A/V3-B, no N-1/K-1/L-3), 0x580 4.0.0, 0x620 4.0.1; unknown/misaligned leaks abort before ROP"
  );
  return profiles.join("\n");
}

export { V304_PROFILE, V304_MAIN_OFFSETS, V304_CHAIN } from "./v304/profile.ts";
export { V305_PROFILE, V305_MAIN_OFFSETS, V305_CHAIN } from "./v305/profile.ts";
export { V400_PROFILE, V400_MAIN_OFFSETS, V400_L3_BODY_LEN } from "./v400/profile.ts";
export { V401_PROFILE, V401_MAIN_OFFSETS, V401_L3_BODY_LEN } from "./v401/profile.ts";
export type {
  ChainKind,
  MainOffsets,
  ProfileOverrideInput,
  VersionFeatures,
  VersionId,
  VersionProfile,
  VersionSelector
} from "./types.ts";
