/**
 * MK8DX v4.0.1 L-3 ROP payload builder. Reuses the v4.0.0 body/frame layout;
 * only the entry points re-default the profile to V401_PROFILE for the shifted
 * v4.0.1 gadget/scratch targets.
 */

import type { VersionProfile } from "../types.ts";
import {
  buildL3DisplayPayload as buildL3DisplayPayloadV400,
  buildL3RopPayload as buildL3RopPayloadV400,
  buildV4SurvivableDisplayPlan as buildV4SurvivableDisplayPlanV400,
  type L3DisplayRoundInput,
  type L3RopBuildResult,
  type V4DisplayPlan
} from "../v400/rop.ts";
import { V401_PROFILE } from "./profile.ts";

export { maxRopFrames, maxTextLengthForBothFields } from "../v400/rop.ts";
export type { L3RopBuildResult, V4DisplayRoundPlan } from "../v400/rop.ts";

export function buildL3RopPayload(
  text: string,
  mainBase: bigint,
  profile: VersionProfile = V401_PROFILE
): L3RopBuildResult {
  return buildL3RopPayloadV400(text, mainBase, profile);
}

export function buildL3DisplayPayload(input: L3DisplayRoundInput): L3RopBuildResult {
  return buildL3DisplayPayloadV400({
    ...input,
    profile: input.profile ?? V401_PROFILE
  });
}

export const buildL3SurvivableDisplayPayload = buildL3DisplayPayload;

export function buildV4SurvivableDisplayPlan(
  text: string,
  mainBase: bigint,
  profile: VersionProfile = V401_PROFILE,
  scratchRelative?: bigint
): V4DisplayPlan {
  return buildV4SurvivableDisplayPlanV400(text, mainBase, profile, scratchRelative);
}

export type { L3DisplayRoundInput, V4DisplayPlan };
