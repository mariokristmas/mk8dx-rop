import * as assert from "node:assert/strict";
import { test } from "node:test";
import { parseCliArgs } from "../../../src/options.ts";

test("CLI defaults use auto version selection", () => {
  const defaults = parseCliArgs([]);
  assert.equal(defaults.version, "auto");
  assert.equal(defaults.targetHost, "127.0.0.1");
  assert.equal(defaults.text, "Mario Kristmas!");
  assert.equal(defaults.verbose, false);
  assert.equal(defaults.help, false);
});

test("CLI accepts v4.0.1 aliases and rejects removed override/timing flags", () => {
  for (const value of ["4.0.1", "v401", "401", "v4.0.1"]) {
    assert.equal(parseCliArgs(["--version", value]).version, "4.0.1");
  }
  assert.equal(parseCliArgs(["--profile=v401"]).version, "4.0.1");

  for (const args of [
    ["--w20", "0xc0a8016c0000c000"],
    ["--w28", "0x18083206"],
    ["--w2c", "0x016cc000"],
    ["--n1-attempts", "5"],
    ["--scratch", "0x12a0000"],
    ["--sdk-delta", "0x1a4e000"],
    ["--wait-ms", "1500"],
    ["--port-a", "45123"]
  ]) {
    assert.throws(() => parseCliArgs(args), /Unknown option/);
  }
});
