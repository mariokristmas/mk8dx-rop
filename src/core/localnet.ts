/** Local network-interface discovery used to pick victim LAN IP / broadcast / source IP. */

import * as os from "node:os";
import { assumeSlash24Broadcast, computeBroadcast, ipv4ToUint32 } from "./ipv4.ts";

export interface LocalIpv4Interface {
  name: string;
  address: string;
  netmask: string;
  broadcast: string;
  internal: boolean;
}

export function listLocalIpv4Interfaces(): LocalIpv4Interface[] {
  const result: LocalIpv4Interface[] = [];
  const interfaces = os.networkInterfaces();
  for (const [name, entries] of Object.entries(interfaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family !== "IPv4") continue;
      if (!entry.address || !entry.netmask) continue;
      let broadcast: string;
      try {
        broadcast = computeBroadcast(entry.address, entry.netmask);
      } catch {
        broadcast = assumeSlash24Broadcast(entry.address);
      }
      result.push({
        name,
        address: entry.address,
        netmask: entry.netmask,
        broadcast,
        internal: Boolean(entry.internal)
      });
    }
  }
  return result;
}

export function interfaceScore(entry: LocalIpv4Interface): number {
  if (entry.internal || entry.address.startsWith("127.")) return -1000;
  const numeric = ipv4ToUint32(entry.address);
  const firstOctet = numeric >>> 24;
  const secondOctet = (numeric >>> 16) & 0xff;
  let score = 0;
  if (firstOctet === 192 && secondOctet === 168) score += 100;
  else if (firstOctet === 10) score += 80;
  else if (firstOctet === 172 && secondOctet >= 16 && secondOctet <= 31) score += 70;
  else if (firstOctet === 169 && secondOctet === 254) score -= 200;
  else score += 20;
  if (/^(en|eth|wlan|wl)/i.test(entry.name)) score += 20;
  if (/^(utun|tun|tap|docker|bridge|vmnet|vbox|zt)/i.test(entry.name)) score -= 50;
  return score;
}

export function detectLocalLanInterface(): LocalIpv4Interface | undefined {
  const candidates = listLocalIpv4Interfaces()
    .filter((entry) => !entry.internal && !entry.address.startsWith("127.") && !entry.address.startsWith("169.254."))
    .sort((a, b) => interfaceScore(b) - interfaceScore(a));
  return candidates[0];
}

export function findInterfaceByAddress(address: string): LocalIpv4Interface | undefined {
  return listLocalIpv4Interfaces().find((entry) => entry.address === address);
}

/** Find the highest-ranked local IPv4 interface whose subnet contains `address` (e.g. a victim on the LAN). */
export function findInterfaceContainingAddress(address: string): LocalIpv4Interface | undefined {
  const target = ipv4ToUint32(address);
  return listLocalIpv4Interfaces()
    .filter((entry) => {
      if (entry.internal || entry.address.startsWith("127.")) return false;
      try {
        const addr = ipv4ToUint32(entry.address);
        const mask = ipv4ToUint32(entry.netmask);
        return (target & mask) >>> 0 === (addr & mask) >>> 0;
      } catch {
        return false;
      }
    })
    .sort((a, b) => interfaceScore(b) - interfaceScore(a))[0];
}
