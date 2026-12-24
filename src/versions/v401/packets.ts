/**
 * MK8DX v4.0.1 packet builders. Reuses the v4.0.0 Chain A / N-1 / K-1 wire
 * geometry (identical); only the N-1 entry point re-defaults the profile to
 * V401_PROFILE for the shifted v4.0.1 grid offsets.
 */

import type { VersionProfile } from "../types.ts";
import {
  buildChainACreationPayload,
  buildChainAMeshJoinPayload,
  buildChainAPrefill,
  buildChainAType7Payload,
  buildK1Payload,
  buildN1Packet as buildN1PacketV400,
  buildN1SurvivableDisplayPacket,
  buildN1DisplayPacket,
  parseJoinResponseLeak
} from "../v400/packets.ts";
import { V401_PROFILE } from "./profile.ts";

export {
  buildChainACreationPayload,
  buildChainAMeshJoinPayload,
  buildChainAPrefill,
  buildChainAType7Payload,
  buildK1Payload,
  buildN1SurvivableDisplayPacket,
  buildN1DisplayPacket,
  parseJoinResponseLeak
};
export type { V4DisplayRoundKind, V4DisplayN1Input } from "../v400/packets.ts";

export function buildN1Packet(mainBase: bigint, profile: VersionProfile = V401_PROFILE): Buffer {
  return buildN1PacketV400(mainBase, profile);
}
