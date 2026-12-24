/**
 * Shared nn::err::ApplicationErrorArg builder and text/store helpers.
 * Pure buffer manipulation only; no sockets or timers in this module.
 */

import {
  APPLICATION_ERROR_ARG_SIZE,
  APPLICATION_ERROR_CODE_OFFSET,
  APPLICATION_ERROR_DIALOG_OFFSET,
  APPLICATION_ERROR_FULLSCREEN_OFFSET,
  APPLICATION_ERROR_LANGUAGE_OFFSET,
  MAX_APPLICATION_ERROR_TEXT
} from "./constants.ts";

export interface ApplicationErrorArgBuild {
  arg: Buffer;
  stores: Array<{ offset: number; value: bigint }>;
  textBytes: Buffer;
}

export interface ApplicationErrorArgChunk {
  offset: number;
  bytes: Buffer;
}

export type ApplicationErrorArgRoundKind = "W3" | "F0" | "F1" | "F2";

export interface ApplicationErrorArgRound {
  kind: ApplicationErrorArgRoundKind;
  chunks: ApplicationErrorArgChunk[];
}

export function validateAsciiText(text: string): Buffer {
  for (const ch of text) {
    const code = ch.codePointAt(0);
    if (code === undefined) continue;
    const printable = code >= 0x20 && code <= 0x7e;
    const allowedWhitespace = code === 0x09 || code === 0x0a || code === 0x0d;
    if (!printable && !allowedWhitespace) {
      throw new RangeError(
        `Payload text must be ASCII (no NUL/control characters); offending code point 0x${code.toString(16)}`
      );
    }
  }
  const bytes = Buffer.from(text, "ascii");
  if (bytes.length > MAX_APPLICATION_ERROR_TEXT) {
    throw new RangeError(
      `Payload text is ${bytes.length} bytes; ApplicationErrorArg message fields hold at most ` +
        `0x${MAX_APPLICATION_ERROR_TEXT.toString(16)} (${MAX_APPLICATION_ERROR_TEXT}) bytes`
    );
  }
  return bytes;
}

export function requiredStoreCountForTextLength(textLength: number): number {
  if (textLength === 0) {
    return 3;
  }
  const dialogStores = Math.ceil((APPLICATION_ERROR_DIALOG_OFFSET + textLength) / 8);
  const fullStores = Math.ceil((4 + textLength) / 8);
  return dialogStores + fullStores;
}

/** Largest ASCII text length (bytes) whose qword-store count fits `maxStores`. */
export function maxTextLengthForStoreBudget(maxStores: number): number {
  let maxLength = 0;
  for (let len = 0; len <= MAX_APPLICATION_ERROR_TEXT; len += 1) {
    if (requiredStoreCountForTextLength(len) <= maxStores) {
      maxLength = len;
    }
  }
  return maxLength;
}

/**
 * Build the 0x1014-byte ApplicationErrorArg image in scratch and extract the
 * non-zero little-endian qwords that the store gadget writes.
 *
 * Layout:
 *   +0x000 type=2, +0x001 flag=1
 *   +0x008 u32 errorCodeNumber=1
 *   +0x00c "en-US\0\0\0"
 *   +0x014 dialogMessage (UTF-8/ASCII, NUL terminated, 0x800-byte field)
 *   +0x814 fullScreenMessage (same)
 *
 * Scratch main+0x12a0000 is verified zero in the lab, so all-zero qwords are
 * omitted. For "Hello World!" this yields exactly the six validated stores
 * from ryu401_hello.py / 401-N §6.2.
 */
export function buildApplicationErrorArg(text: string): ApplicationErrorArgBuild {
  const textBytes = validateAsciiText(text);
  const arg = Buffer.alloc(APPLICATION_ERROR_ARG_SIZE);
  arg[0] = 2;
  arg[1] = 1;
  arg.writeUInt32LE(1, APPLICATION_ERROR_CODE_OFFSET);
  Buffer.from("en-US\0\0\0", "ascii").copy(arg, APPLICATION_ERROR_LANGUAGE_OFFSET);
  textBytes.copy(arg, APPLICATION_ERROR_DIALOG_OFFSET);
  arg[APPLICATION_ERROR_DIALOG_OFFSET + textBytes.length] = 0;
  textBytes.copy(arg, APPLICATION_ERROR_FULLSCREEN_OFFSET);
  arg[APPLICATION_ERROR_FULLSCREEN_OFFSET + textBytes.length] = 0;

  const stores: Array<{ offset: number; value: bigint }> = [];
  for (let offset = 0; offset + 8 <= arg.length; offset += 8) {
    const value = arg.readBigUInt64LE(offset);
    if (value !== 0n) {
      stores.push({ offset, value });
    }
  }
  // APPLICATION_ERROR_ARG_SIZE (0x1014) is not 8-byte aligned, so the final
  // partial qword (bytes 0x1010..0x1013) is never written to scratch by the
  // qword-store chain. It can only become non-zero when fullScreenMessage is
  // filled near its 0x800-byte limit, which the supported ROP display budgets
  // preclude. Assert that invariant so a future frame-budget increase fails
  // loudly instead of silently dropping bytes it cannot store.
  const trailingBytes = arg.length % 8;
  if (trailingBytes !== 0 && arg.subarray(arg.length - trailingBytes).some((byte) => byte !== 0)) {
    throw new Error("ApplicationErrorArg trailing partial qword is non-zero; it cannot be stored by the ROP chain");
  }
  return { arg, stores, textBytes };
}

/**
 * Split the ApplicationErrorArg image into 12-byte chunks for the v4
 * block-write32 clean-display path (agent313 §2.4):
 *  - dialog chunks from offset 0 while offset < 0x14 + textLen (12-byte step)
 *  - fullscreen chunks from offset 0x814 while offset < 0x814 + textLen (if textLen > 0)
 * The arg buffer is zero-filled, so trailing bytes/NULs are included verbatim.
 */
export function buildApplicationErrorArgChunks(text: string): {
  arg: Buffer;
  chunks: ApplicationErrorArgChunk[];
  textBytes: Buffer;
} {
  const built = buildApplicationErrorArg(text);
  const arg = built.arg;
  const textLen = built.textBytes.length;
  const chunks: ApplicationErrorArgChunk[] = [];
  const emit = (offset: number): void => {
    const bytes = Buffer.alloc(12);
    arg.copy(bytes, 0, offset, Math.min(arg.length, offset + 12));
    chunks.push({ offset, bytes });
  };
  for (let offset = 0; offset < APPLICATION_ERROR_DIALOG_OFFSET + textLen; offset += 12) {
    emit(offset);
  }
  if (textLen > 0) {
    for (
      let offset = APPLICATION_ERROR_FULLSCREEN_OFFSET;
      offset < APPLICATION_ERROR_FULLSCREEN_OFFSET + textLen;
      offset += 12
    ) {
      emit(offset);
    }
  }
  return { arg, chunks, textBytes: built.textBytes };
}

/**
 * Plan W3/F0/F1/F2 clean-display rounds from the 12-byte chunks:
 * floor(C/3) full W3 rounds plus one final round: F0 (rem 0), F1 (rem 1) or F2 (rem 2).
 */
export function planApplicationErrorArgRounds(text: string): {
  arg: Buffer;
  chunks: ApplicationErrorArgChunk[];
  textBytes: Buffer;
  rounds: ApplicationErrorArgRound[];
} {
  const { arg, chunks, textBytes } = buildApplicationErrorArgChunks(text);
  const fullRounds = Math.floor(chunks.length / 3);
  const rem = chunks.length - 3 * fullRounds;
  const rounds: ApplicationErrorArgRound[] = [];
  for (let r = 0; r < fullRounds; r += 1) {
    rounds.push({ kind: "W3", chunks: chunks.slice(3 * r, 3 * r + 3) });
  }
  const tail = chunks.slice(3 * fullRounds);
  if (rem === 0) {
    rounds.push({ kind: "F0", chunks: [] });
  } else if (rem === 1) {
    rounds.push({ kind: "F1", chunks: tail });
  } else {
    rounds.push({ kind: "F2", chunks: tail });
  }
  return { arg, chunks, textBytes, rounds };
}
