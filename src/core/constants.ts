/**
 * Shared wire/protocol constants for the MK8DX LAN exploit chains.
 *
 * Version-specific main-relative offsets and profile data live under
 * `src/versions/<id>/profile.ts`.
 */

export const K_FIXED = Buffer.from("ABCDEFGHIJKLMNOP", "ascii");

/** Pia packet magic shared by type-1 and type-2 packets. */
export const TYPE2_MAGIC = Buffer.from([0x32, 0xab, 0x98, 0x64]);

export const DEFAULT_TARGET = "127.0.0.1";
export const DEFAULT_BROWSE_PORT = 30000;
export const DEFAULT_PIA_PORT = 40000;
export const DEFAULT_PORT_A = 45123;
export const DEFAULT_PORT_B = 45124;
export const DEFAULT_TEXT = "Mario Kristmas!";

export const DEFAULT_TIMEOUT_MS = 2000;
export const DEFAULT_TYPE3_TIMEOUT_MS = 1000;
export const DEFAULT_N1_ATTEMPTS = 3;
export const DEFAULT_WAIT_MS = 1000;

/** v3.0.4 timing/retry defaults (from the 304A/304B profile specification). */
export const DEFAULT_BROWSE_ATTEMPTS = 3;
export const DEFAULT_BROWSE_RETRY_GAP_MS = 250;
export const DEFAULT_PIA_TICK_MS = 500;
export const DEFAULT_CREATIONS = 13;
export const DEFAULT_CREATION_GAP_MS = 120;
export const DEFAULT_ACK_TIMEOUT_MS = 500;
export const DEFAULT_FILL_RETRIES = 2;
export const DEFAULT_ECHO_TIMEOUT_MS = 2000;
export const DEFAULT_ECHO_ATTEMPTS = 4;
export const DEFAULT_FILL_CYCLES = 2;

export const TYPE3_PORT_CANDIDATES = [0xc000, 0xc001, 0xc002, 0xc003] as const;

/** Auto-version probe defaults (agent311 §2.1.3). */
export const DEFAULT_PROBE_ATTEMPTS = 2;
export const DEFAULT_PROBE_TIMEOUT_MS = 1000;
export const PROBE_RETRY_GAP_MS = 100;

/** Clean-return display ApplicationErrorArg staging text budget (v3/v4, both fields). */
export const MAX_DISPLAY_TEXT_BYTES = 36;

/** Inter-packet gap (ms) between v3 V3-A staging packets / final V3-B call. */
export const SURVIVABLE_PACKET_GAP_MS = 100;

/** ApplicationErrorArg is 0x1014 bytes; each embedded message field is 0x800 bytes. */
export const APPLICATION_ERROR_ARG_SIZE = 0x1014;
export const APPLICATION_ERROR_CODE_OFFSET = 0x08;
export const APPLICATION_ERROR_LANGUAGE_OFFSET = 0x0c;
export const APPLICATION_ERROR_DIALOG_OFFSET = 0x14;
export const APPLICATION_ERROR_FULLSCREEN_OFFSET = 0x814;
/** Requested safe maximum for user-supplied ASCII text (field holds up to 0x7fe + NUL). */
export const MAX_APPLICATION_ERROR_TEXT = 0x7f0;

export const U64_MASK = (1n << 64n) - 1n;
/**
 * Switch 2 backwards-compatibility (BC) loader layout:
 * - rtld has one extra page for CompatibilityParameter -> main_base low16 = 0x5000.
 * - nnCompatTrampoline/nnCompatThin/nnCompat are mapped between main and
 *   subsdk0/sdk, adding 0xd997000 bytes (measured on Switch 2 fw 23.5.0,
 *   MK8DX 3.0.5 BC: sdk_base = main_base + 0xf3e0000 vs native 0x1a49000).
 */
export const SWITCH2_COMPAT_MAIN_BASE_LOW16 = 0x5000n;
export const SWITCH2_COMPAT_MODULE_BYTES = 0xd997000n;
