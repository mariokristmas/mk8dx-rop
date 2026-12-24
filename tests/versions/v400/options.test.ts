import * as assert from "node:assert/strict";
import { test } from "node:test";
import { parseCliArgs } from "../../../src/options.ts";

test("CLI --version/--profile accepts v4.0.0 aliases", () => {
  for (const value of ["4.0.0", "v400", "400", "v4.0.0", "V400"]) {
    assert.equal(parseCliArgs(["--version", value]).version, "4.0.0");
  }
  assert.equal(parseCliArgs(["--profile", "v400"]).version, "4.0.0");
  const parsed = parseCliArgs(["--version", "4.0.0", "--target", "127.0.0.1", "--verbose"]);
  assert.equal(parsed.targetHost, "127.0.0.1");
  assert.equal(parsed.verbose, true);
});

test("CLI defaults use auto version selection and reject removed flags", () => {
  const defaults = parseCliArgs([]);
  assert.equal(defaults.version, "auto");
  assert.equal(defaults.text, "Mario Kristmas!");
  for (const args of [
    ["--version", "v400", "--n1-attempts", "5"],
    ["--version", "v400", "--scratch", "0x12a1000"],
    ["--version", "v400", "--sdk-delta", "0x1a4f000"],
    ["--version", "v400", "--wait-ms", "1500"],
    ["--version", "v400", "--port-b", "40000"]
  ]) {
    assert.throws(() => parseCliArgs(args), /Unknown option/);
  }
});
