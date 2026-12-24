import * as assert from "node:assert/strict";
import { test } from "node:test";
import { assumeSlash24Broadcast, computeBroadcast, ipv4ToUint32, uint32ToIpv4 } from "../../src/core/ipv4.ts";
import { parseCliArgs } from "../../src/options.ts";

test("CLI parsing defaults and explicit options", () => {
  const defaults = parseCliArgs([]);
  assert.equal(defaults.version, "auto");
  assert.equal(defaults.targetHost, "127.0.0.1");
  assert.equal(defaults.text, "Mario Kristmas!");
  assert.equal(defaults.verbose, false);
  assert.equal(defaults.help, false);

  const parsed = parseCliArgs(["--target", "127.0.0.1", "--text", "Hello from TS", "--verbose"]);
  assert.equal(parsed.targetHost, "127.0.0.1");
  assert.equal(parsed.text, "Hello from TS");
  assert.equal(parsed.verbose, true);
});

test("CLI validation rejects invalid options and removed diagnostic/timing/override flags", () => {
  assert.equal(parseCliArgs(["--help"]).help, true);
  assert.equal(parseCliArgs(["-v", "--target=127.0.0.1"]).verbose, true);
  assert.throws(() => parseCliArgs(["--target", "not-an-ip"]), /Invalid IPv4/);
  assert.throws(() => parseCliArgs(["--unknown"]), /Unknown option/);
  assert.throws(() => parseCliArgs(["positional"]), /positional argument/);
  assert.throws(() => parseCliArgs(["--text", "caf\u00e9"]), /ASCII/);

  for (const flag of [
    "--victim-lan-ip",
    "--broadcast-ip",
    "--source-ip",
    "--port-a",
    "--port-b",
    "--browse-port",
    "--pia-port",
    "--w20",
    "--w28",
    "--w2c",
    "--timeout-ms",
    "--type3-timeout-ms",
    "--pia-tick-ms",
    "--wait-ms",
    "--scratch",
    "--sdk-delta",
    "--n1-attempts",
    "--browse-attempts",
    "--creations",
    "--creation-gap-ms",
    "--ack-timeout-ms",
    "--fill-retries",
    "--echo-timeout-ms",
    "--echo-attempts",
    "--fill-cycles",
    "--probe-attempts",
    "--probe-timeout-ms"
  ]) {
    assert.throws(() => parseCliArgs([flag, "1"]), /Unknown option/, flag);
  }
});

test("IPv4 helpers compute broadcast and round-trip uint32", () => {
  assert.equal(ipv4ToUint32("192.168.1.108"), 0xc0a8016c);
  assert.equal(uint32ToIpv4(0xc0a8016c), "192.168.1.108");
  assert.equal(computeBroadcast("192.168.1.108", "255.255.255.0"), "192.168.1.255");
  assert.equal(computeBroadcast("10.1.2.3", "255.255.0.0"), "10.1.255.255");
  assert.equal(assumeSlash24Broadcast("172.16.5.9"), "172.16.5.255");
});

test("--payload is an alias for --text", () => {
  assert.equal(parseCliArgs(["--payload", "alias text"]).text, "alias text");
  assert.equal(parseCliArgs(["--payload=inline"]).text, "inline");
});
