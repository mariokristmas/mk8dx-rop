import * as assert from "node:assert/strict";
import { test } from "node:test";
import { parseCliArgs } from "../../../src/options.ts";

test("CLI --version/--profile accepts v3.0.4 aliases", () => {
  for (const value of ["3.0.4", "v304", "304", "v3.0.4", "V304"]) {
    const parsed = parseCliArgs(["--version", value]);
    assert.equal(parsed.version, "3.0.4");
  }
  assert.equal(parseCliArgs(["--profile", "v304"]).version, "3.0.4");
  const parsed = parseCliArgs(["--version", "3.0.4", "--target", "127.0.0.1", "--verbose"]);
  assert.equal(parsed.targetHost, "127.0.0.1");
  assert.equal(parsed.verbose, true);
});

test("CLI accepts auto selectors and rejects unknown versions", () => {
  assert.equal(parseCliArgs([]).version, "auto");
  assert.equal(parseCliArgs(["--version", "auto"]).version, "auto");
  assert.equal(parseCliArgs(["--version", "AUTO"]).version, "auto");
  assert.equal(parseCliArgs(["--profile", "Auto"]).version, "auto");
  assert.throws(() => parseCliArgs(["--version", "9.9.9"]), /Unknown version profile/);
  assert.throws(() => parseCliArgs(["--profile", "v999"]), /Unknown version profile/);
  assert.throws(() => parseCliArgs(["--list-versions=1"]), /does not take a value/);
});

test("CLI rejects removed timing and override flags", () => {
  for (const args of [
    ["--victim-lan-ip", "192.168.1.108"],
    ["--port-a", "46000"],
    ["--creations", "10"],
    ["--browse-attempts", "5"],
    ["--scratch", "0x129b000"],
    ["--sdk-delta", "0x1a49000"]
  ]) {
    assert.throws(() => parseCliArgs(args), /Unknown option/);
  }
});
