/**
 * MK8DX v3.0.5 plaintext Pia packet builders/parsers.
 * Wire format and geometry are identical to v3.0.4, so the version-independent
 * builders are re-exported directly; only the echo-reply parser needs a v3.0.5
 * profile default (shifted StationAddress vptr offset / leak fingerprint).
 */

import { V305_PROFILE } from "./profile.ts";
import type { VersionProfile } from "../types.ts";
import { parseV304EchoReplyPlaintext, type V304EchoLeak, type V304StationAck } from "../v304/packets.ts";

export {
  buildPlainPiaPacket,
  buildV304CreationPacket as buildV305CreationPacket,
  buildV304EchoPacket as buildV305EchoPacket,
  buildV304Type3Packet as buildV305Type3Packet,
  parseStationAckPlaintext,
  parseV304Type3ReplyPlaintext as parseV305Type3ReplyPlaintext,
  unwrapPiaReply
} from "../v304/packets.ts";

export type V305EchoLeak = V304EchoLeak;
export type V305StationAck = V304StationAck;

export function parseV305EchoReplyPlaintext(
  plaintext: Buffer,
  profile: VersionProfile = V305_PROFILE
): V305EchoLeak | null {
  return parseV304EchoReplyPlaintext(plaintext, profile);
}
