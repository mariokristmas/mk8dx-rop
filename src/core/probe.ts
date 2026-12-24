/**
 * --version auto family probe (agent311 §2.1.3, run post-K_pia in auto).
 *
 * Sends plaintext Pia type-1 packets carrying the LAN type-3 0x4400 request
 * for ports 0xc000..0xc003 and classifies any Pia reply by its wire header
 * only (no K_pia needed). In auto this is a diagnostic family hint only:
 * live v3.0.5 can be silent here, so final profile selection is always the
 * post-K_pia Chain A leak fingerprint (selectAutoProfileByVptr).
 */

import {
  DEFAULT_PROBE_ATTEMPTS,
  DEFAULT_PROBE_TIMEOUT_MS,
  PROBE_RETRY_GAP_MS,
  TYPE2_MAGIC,
  TYPE3_PORT_CANDIDATES
} from "./constants.ts";
import { delay, type Logger } from "./logger.ts";
import { UdpSocket, type ReceivedDatagram } from "./udp.ts";
import { buildPlainType3Packet } from "./wire.ts";

export interface ProbeReplyClassification {
  pia: boolean;
  type?: 1 | 2;
  length: number;
}

/**
 * Classify a received probe datagram as a valid Pia reply iff:
 *   len >= 0x24, bytes 0..3 == 32 AB 98 64, type byte is 1 (plaintext) or 2
 *   (encrypted AES-GCM). No key is required to inspect the wire header.
 */
export function classifyProbeReply(data: Buffer): ProbeReplyClassification {
  const length = data.length;
  if (length < 0x24) {
    return { pia: false, length };
  }
  if (!data.subarray(0, 4).equals(TYPE2_MAGIC)) {
    return { pia: false, length };
  }
  const typeByte = data[4];
  if (typeByte === 1 || typeByte === 2) {
    return { pia: true, type: typeByte, length };
  }
  return { pia: false, length };
}

/** The four 0x4c-byte plaintext type-1 LAN type-3 0x4400 request packets. */
export function buildProbePackets(victimLanIp: string): Buffer[] {
  return TYPE3_PORT_CANDIDATES.map((portCandidate) => buildPlainType3Packet(victimLanIp, portCandidate));
}

/** Minimal socket surface used by the probe (UdpSocket satisfies it; tests can mock it). */
export interface ProbeSocket {
  bind(address: string, port: number): Promise<void>;
  send(data: Buffer, port: number, host: string): Promise<number>;
  recv(timeoutMs: number): Promise<ReceivedDatagram | null>;
  close(): Promise<void>;
  boundAddress?(): string;
}

export interface ProbeOptions {
  targetHost: string;
  piaPort: number;
  victimLanIp: string;
  sourceIp: string;
  probeAttempts?: number;
  probeTimeoutMs?: number;
  /** Internal retry gap; defaults to PROBE_RETRY_GAP_MS (100 ms). */
  retryGapMs?: number;
  /** Optional ephemeral-port exclusions (CLI --port-a/--port-b). */
  portA?: number;
  portB?: number;
  /** Test seam: create a fresh socket per attempt (defaults to UdpSocket). */
  createSocket?: () => ProbeSocket;
}

export interface ProbeResult {
  reply: boolean;
  type?: 1 | 2;
  /** Reply source as "address:port" (victim station port, e.g. 0xc000..0xc003). */
  source?: string;
  length?: number;
  attempts: number;
  packetsSent: number;
  timeoutMs: number;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function boundPortOf(socket: ProbeSocket): number | null {
  if (typeof socket.boundAddress !== "function") {
    return null;
  }
  try {
    const address = socket.boundAddress();
    const colon = address.lastIndexOf(":");
    if (colon < 0) return null;
    const port = Number(address.slice(colon + 1));
    return Number.isInteger(port) && port > 0 ? port : null;
  } catch {
    return null;
  }
}

/**
 * Run probe attempts (default 2), each on a fresh ephemeral UDP socket
 * bound to `sourceIp:0` (never --port-a/--port-b). Per attempt all four
 * 0x4c-byte requests are sent back-to-back to target:piaPort, then the socket
 * waits up to `probeTimeoutMs` for any valid Pia reply (malformed/other
 * datagrams are ignored until the deadline). Any valid reply => v3 family;
 * all attempts silent => v4 candidate.
 */
export async function probePlaintextType3(
  options: ProbeOptions,
  logger?: Logger,
  stageLabel = "[probe]"
): Promise<ProbeResult> {
  const attempts = options.probeAttempts ?? DEFAULT_PROBE_ATTEMPTS;
  const timeoutMs = options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const retryGapMs = options.retryGapMs ?? PROBE_RETRY_GAP_MS;
  const packets = buildProbePackets(options.victimLanIp);
  const createSocket = options.createSocket ?? (() => new UdpSocket());
  let packetsSent = 0;

  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    if (attempt > 1 && retryGapMs > 0) {
      await delay(retryGapMs);
    }
    let socket = createSocket();
    try {
      let bound = false;
      for (let bindTry = 0; bindTry < 4; bindTry += 1) {
        try {
          await socket.bind(options.sourceIp, 0);
        } catch (err) {
          throw new Error(`Failed to bind auto probe UDP socket on ${options.sourceIp}:0: ${errorMessage(err)}`);
        }
        const port = boundPortOf(socket);
        const collides = port !== null && (port === options.portA || port === options.portB);
        if (!collides) {
          bound = true;
          break;
        }
        await socket.close();
        socket = createSocket();
      }
      if (!bound) {
        throw new Error("Failed to bind an ephemeral auto probe UDP socket avoiding --port-a/--port-b");
      }

      logger?.debug(
        `${stageLabel} probe attempt ${attempt}/${attempts}: sending ${packets.length}x 0x4c plaintext ` +
          `type-1 type-3 0x4400 requests from ${socket.boundAddress?.() ?? `${options.sourceIp}:0`} ` +
          `to ${options.targetHost}:${options.piaPort} (timeout ${timeoutMs} ms)`
      );
      for (const packet of packets) {
        await socket.send(packet, options.piaPort, options.targetHost);
        packetsSent += 1;
      }

      const deadline = Date.now() + timeoutMs;
      for (;;) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) break;
        const received = await socket.recv(remaining);
        if (!received) break;
        const classification = classifyProbeReply(received.data);
        logger?.debug(
          `${stageLabel} probe attempt ${attempt}/${attempts}: datagram from ` +
            `${received.rinfo.address}:${received.rinfo.port} len=0x${received.data.length.toString(16)} ` +
            `pia=${classification.pia}${classification.type !== undefined ? ` type=${classification.type}` : ""}`
        );
        if (classification.pia && classification.type !== undefined) {
          const source = `${received.rinfo.address}:${received.rinfo.port}`;
          return {
            reply: true,
            type: classification.type,
            source,
            length: received.data.length,
            attempts: attempt,
            packetsSent,
            timeoutMs
          };
        }
      }
      logger?.debug(`${stageLabel} probe attempt ${attempt}/${attempts}: no valid Pia reply within ${timeoutMs} ms`);
    } finally {
      await socket.close();
    }
  }

  return {
    reply: false,
    attempts,
    packetsSent,
    timeoutMs
  };
}
