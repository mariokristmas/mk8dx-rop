/** Small IPv4 parsing/formatting helpers (no network I/O). */

export function parseIpv4(ip: string): Buffer {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) {
    throw new Error(`Invalid IPv4 address: ${JSON.stringify(ip)}`);
  }
  const bytes = parts.map((part) => {
    if (!/^\d{1,3}$/.test(part)) {
      throw new Error(`Invalid IPv4 address: ${JSON.stringify(ip)}`);
    }
    const value = Number(part);
    if (!Number.isInteger(value) || value < 0 || value > 255) {
      throw new Error(`Invalid IPv4 address: ${JSON.stringify(ip)}`);
    }
    return value;
  });
  return Buffer.from(bytes);
}

export function ipv4ToUint32(ip: string): number {
  const b = parseIpv4(ip);
  return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
}

export function uint32ToIpv4(value: number): string {
  const v = value >>> 0;
  return `${(v >>> 24) & 0xff}.${(v >>> 16) & 0xff}.${(v >>> 8) & 0xff}.${v & 0xff}`;
}

export function isLoopbackIpv4(ip: string): boolean {
  return ipv4ToUint32(ip) >>> 24 === 127;
}

export function computeBroadcast(ip: string, netmask: string): string {
  const addr = ipv4ToUint32(ip);
  const mask = ipv4ToUint32(netmask);
  const broadcast = ((addr & mask) | (~mask >>> 0)) >>> 0;
  return uint32ToIpv4(broadcast);
}

/** Fallback when no netmask is known: assume a /24 (e.g. 192.168.1.108 -> 192.168.1.255). */
export function assumeSlash24Broadcast(ip: string): string {
  const addr = ipv4ToUint32(ip);
  return uint32ToIpv4(((addr & 0xffffff00) | 0xff) >>> 0);
}
