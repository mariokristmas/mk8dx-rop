/**
 * Shared u64/u32 range-check helpers used by the packet/ROP builders across
 * profiles. Pure helpers; no I/O.
 */

import { U64_MASK } from "./constants.ts";

const U32_MASK = 0xffffffffn;

export function checkU64(value: bigint, name: string): bigint {
  if (value < 0n || value > U64_MASK) {
    throw new RangeError(`${name} out of u64 range: ${value.toString()}`);
  }
  return value;
}

export function checkU32(value: bigint, name: string): number {
  if (value < 0n || value > U32_MASK) {
    throw new RangeError(`${name} out of u32 range: 0x${value.toString(16)}`);
  }
  return Number(value);
}
