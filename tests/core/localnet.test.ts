import * as assert from "node:assert/strict";
import { test } from "node:test";
import {
  detectLocalLanInterface,
  findInterfaceByAddress,
  interfaceScore,
  listLocalIpv4Interfaces,
  type LocalIpv4Interface
} from "../../src/core/localnet.ts";

function makeInterface(overrides: Partial<LocalIpv4Interface>): LocalIpv4Interface {
  return {
    name: "en0",
    address: "192.168.1.10",
    netmask: "255.255.255.0",
    broadcast: "192.168.1.255",
    internal: false,
    ...overrides
  };
}

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

test("listLocalIpv4Interfaces returns well-formed IPv4 entries", () => {
  for (const entry of listLocalIpv4Interfaces()) {
    assert.match(entry.name, /\S/);
    assert.match(entry.address, IPV4);
    assert.match(entry.netmask, IPV4);
    assert.match(entry.broadcast, IPV4);
    assert.equal(typeof entry.internal, "boolean");
  }
});

test("interfaceScore ranks private LAN ranges and physical interfaces above virtual/link-local", () => {
  const lan = interfaceScore(makeInterface({}));
  assert.ok(lan > interfaceScore(makeInterface({ address: "100.64.0.1" })));
  assert.ok(lan > interfaceScore(makeInterface({ name: "docker0" })));
  assert.ok(
    interfaceScore(makeInterface({ address: "10.0.0.1" })) > interfaceScore(makeInterface({ address: "172.30.0.1" }))
  );
  assert.equal(interfaceScore(makeInterface({ internal: true })), -1000);
  assert.equal(interfaceScore(makeInterface({ address: "127.0.0.1" })), -1000);
  assert.ok(interfaceScore(makeInterface({ address: "169.254.1.1" })) < 0);
});

test("detectLocalLanInterface yields a non-internal, non-loopback interface when available", () => {
  const iface = detectLocalLanInterface();
  if (iface) {
    assert.equal(iface.internal, false);
    assert.ok(!iface.address.startsWith("127."));
    assert.ok(!iface.address.startsWith("169.254."));
  }
});

test("findInterfaceByAddress round-trips every locally listed address", () => {
  for (const entry of listLocalIpv4Interfaces()) {
    assert.equal(findInterfaceByAddress(entry.address)?.address, entry.address);
  }
});
