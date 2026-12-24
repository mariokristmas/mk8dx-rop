import * as assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildApplicationErrorArg,
  buildApplicationErrorArgChunks,
  planApplicationErrorArgRounds
} from "../../src/core/error_arg.ts";

test("buildApplicationErrorArgChunks chunks dialog/fullscreen with 12-byte steps", () => {
  const hw = buildApplicationErrorArg("Hello World!");
  const res = buildApplicationErrorArgChunks("Hello World!");
  assert.equal(res.chunks.length, 4);
  assert.deepEqual(
    res.chunks.map((chunk) => chunk.offset),
    [0, 0x0c, 0x18, 0x814]
  );
  for (const chunk of res.chunks) {
    assert.equal(chunk.bytes.length, 12);
    assert.equal(chunk.offset % 4, 0);
    assert.deepEqual(chunk.bytes, hw.arg.subarray(chunk.offset, chunk.offset + 12));
  }
  assert.deepEqual(res.chunks[3].bytes, Buffer.from("Hello World!", "ascii"));
  assert.deepEqual(res.arg, hw.arg);
  assert.deepEqual(res.textBytes, Buffer.from("Hello World!", "ascii"));

  const planned = planApplicationErrorArgRounds("Hello World!");
  assert.deepEqual(
    planned.rounds.map((round) => round.kind),
    ["W3", "F1"]
  );
  assert.equal(planned.rounds[0].chunks.length, 3);
  assert.deepEqual(
    planned.rounds[0].chunks.map((chunk) => chunk.offset),
    [0, 0x0c, 0x18]
  );
  assert.equal(planned.rounds[1].chunks.length, 1);
  assert.equal(planned.rounds[1].chunks[0].offset, 0x814);
});

test("planApplicationErrorArgRounds covers 36-byte max, 1-char and empty text", () => {
  const max36 = planApplicationErrorArgRounds("A".repeat(36));
  assert.equal(max36.chunks.length, 8);
  assert.deepEqual(
    max36.chunks.map((chunk) => chunk.offset),
    [0, 0x0c, 0x18, 0x24, 0x30, 0x814, 0x820, 0x82c]
  );
  assert.deepEqual(
    max36.rounds.map((round) => round.kind),
    ["W3", "W3", "F2"]
  );
  assert.deepEqual(
    max36.rounds.map((round) => round.chunks.length),
    [3, 3, 2]
  );

  const one = planApplicationErrorArgRounds("A");
  assert.equal(one.chunks.length, 3);
  assert.deepEqual(
    one.chunks.map((chunk) => chunk.offset),
    [0, 0x0c, 0x814]
  );
  assert.deepEqual(
    one.rounds.map((round) => round.kind),
    ["W3", "F0"]
  );
  assert.equal(one.rounds[1].chunks.length, 0);

  const empty = planApplicationErrorArgRounds("");
  assert.equal(empty.chunks.length, 2);
  assert.deepEqual(
    empty.chunks.map((chunk) => chunk.offset),
    [0, 0x0c]
  );
  assert.deepEqual(
    empty.rounds.map((round) => round.kind),
    ["F2"]
  );
  assert.equal(empty.rounds[0].chunks.length, 2);
});
