import { parseCliArgs, type ResolvedExploitOptions } from "../../src/options.ts";

/** Build resolved options for tests without depending on local network interfaces. */
export function makeTestOptions(extra: string[] = []): ResolvedExploitOptions {
  const parsed = parseCliArgs(["--version", "auto", ...extra]);
  return {
    version: parsed.version,
    targetHost: "127.0.0.1",
    browsePort: 30000,
    piaPort: 40000,
    victimLanIp: "192.168.1.108",
    broadcastIp: "192.168.1.255",
    sourceIp: "127.0.0.1",
    portA: 45123,
    portB: 45124,
    text: parsed.text,
    timeoutMs: 2000,
    type3TimeoutMs: 1000,
    n1Attempts: 3,
    waitMs: 1000,
    browseAttempts: 3,
    piaTickMs: 500,
    creations: 13,
    creationGapMs: 120,
    ackTimeoutMs: 500,
    fillRetries: 2,
    echoTimeoutMs: 2000,
    echoAttempts: 4,
    fillCycles: 2,
    probeAttempts: 2,
    probeTimeoutMs: 1000,
    verbose: parsed.verbose,
    warnings: []
  };
}
