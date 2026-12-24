import * as assert from "node:assert/strict";
import { test } from "node:test";
import { parseCliArgs } from "../../../src/options.ts";

test("CLI --version/--profile accepts v3.0.5 aliases", () => {
  for (const value of ["3.0.5", "v305", "305", "v3.0.5", "V305"]) {
    const parsed = parseCliArgs(["--version", value]);
    assert.equal(parsed.version, "3.0.5");
  }
  assert.equal(parseCliArgs(["--profile", "v305"]).version, "3.0.5");
  const parsed = parseCliArgs(["--version", "3.0.5", "--target", "127.0.0.1", "--text", "Hi", "--verbose"]);
  assert.equal(parsed.text, "Hi");
  assert.equal(parsed.verbose, true);
});

test("CLI defaults and removed flag rejection match v3.0.4", () => {
  const defaults = parseCliArgs([]);
  assert.equal(defaults.version, "auto");
  assert.equal(defaults.text, "Mario Kristmas!");
  assert.throws(() => parseCliArgs(["--version", "v305", "--creations", "10"]), /Unknown option/);
  assert.throws(() => parseCliArgs(["--version", "v305", "--pia-tick-ms", "750"]), /Unknown option/);
  assert.throws(() => parseCliArgs(["--version", "v305", "--fill-cycles", "3"]), /Unknown option/);
});
