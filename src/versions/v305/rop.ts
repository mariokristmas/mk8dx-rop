/**
 * MK8DX v3.0.5 B-1 ROP payload builder.
 * Same geometry and unified SDK-gadget frame layout as v3.0.4 (byte-identical
 * for the same mainBase/text on both v3.0.4 and v3.0.5); profile defaults to
 * V305_PROFILE.
 */

import { V305_PROFILE } from "./profile.ts";
import type { VersionProfile } from "../types.ts";
import {
  buildV304B1Payload,
  buildV304B1PayloadFromStores,
  buildV304B1SurvivableCallPayload,
  buildV304B1SurvivableWritePayload,
  type V304B1BuildOptions,
  type V304B1BuildResult,
  type V304SurvivableCallOptions,
  type V304SurvivableWriteOptions
} from "../v304/rop.ts";

export type V305B1BuildOptions = V304B1BuildOptions;
export type V305B1BuildResult = V304B1BuildResult;

export {
  buildV304B1Packet as buildV305B1Packet,
  maxTextLengthV304B1 as maxTextLengthV305B1,
  V3_SDK_CALL_GADGET_OFFSET,
  V3_SDK_PARK_LOOP_OFFSET,
  V3_SURVIVABLE_BODY_LEN,
  V3_SURVIVABLE_INNER_LEN,
  V3_SURVIVABLE_RAW_LEN
} from "../v304/rop.ts";

export function buildV305B1Payload(
  text: string,
  mainBase: bigint,
  options: V305B1BuildOptions = {}
): V305B1BuildResult {
  return buildV304B1Payload(text, mainBase, {
    ...options,
    profile: options.profile ?? V305_PROFILE
  });
}

export function buildV305B1SurvivableWritePayload(
  mainBase: bigint,
  value: bigint,
  writeAddrRelative?: bigint | number | V304SurvivableWriteOptions,
  options: V304SurvivableWriteOptions = {}
): V305B1BuildResult {
  if (typeof writeAddrRelative === "object" && writeAddrRelative !== null) {
    return buildV304B1SurvivableWritePayload(mainBase, value, {
      ...writeAddrRelative,
      profile: writeAddrRelative.profile ?? V305_PROFILE
    });
  }
  return buildV304B1SurvivableWritePayload(mainBase, value, writeAddrRelative, {
    ...options,
    profile: options.profile ?? V305_PROFILE
  });
}

export function buildV305B1SurvivableCallPayload(
  mainBase: bigint,
  targetFunctionRelative: bigint | number,
  argX0: bigint,
  options: V304SurvivableCallOptions = {}
): V305B1BuildResult {
  return buildV304B1SurvivableCallPayload(mainBase, targetFunctionRelative, argX0, {
    ...options,
    profile: options.profile ?? V305_PROFILE
  });
}

export const buildV305B1CleanWritePayload = buildV305B1SurvivableWritePayload;
export const buildV305B1CleanCallPayload = buildV305B1SurvivableCallPayload;

export function buildV305B1PayloadFromStores(
  stores: ReadonlyArray<{ offset: number; value: bigint }>,
  mainBase: bigint,
  profile: VersionProfile = V305_PROFILE,
  scratchOffset?: bigint
): V305B1BuildResult {
  return buildV304B1PayloadFromStores(stores, mainBase, profile, scratchOffset);
}
