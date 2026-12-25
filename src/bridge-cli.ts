#!/usr/bin/env node
/**
 * Experimental v3.0.5 game-thread/ROP bridge entrypoint.
 *
 * Reuses the production auto leak/selection flow, but replaces the final v3
 * clean-return ShowApplicationError stage with the thread-bridge prototype
 * (V3-A staging + V3-B main+0x573a90 thread launch + worker-thread ROP).
 * The production `npm run exploit` CLI and its flags are unchanged.
 */
import { ConsoleLogger } from "./core/logger.ts";
import { parseCliArgs, resolveOptions, USAGE } from "./options.ts";
import { runExploitAuto } from "./versions/auto.ts";
import { formatVersionList } from "./versions/index.ts";
import { sendV305ThreadBridgePackets, type V305BridgeMode } from "./versions/v304/bridge.ts";

function resolveBridgeMode(): V305BridgeMode {
  const raw = (process.env.MK8DX_BRIDGE_MODE ?? "diagnostic").trim().toLowerCase();
  if (raw === "diagnostic" || raw === "fs-loop" || raw === "show-only") {
    return raw;
  }
  throw new Error(
    `Unknown MK8DX_BRIDGE_MODE=${JSON.stringify(process.env.MK8DX_BRIDGE_MODE)}; ` +
      "expected diagnostic, fs-loop or show-only."
  );
}

async function main(): Promise<void> {
  const parsed = parseCliArgs(process.argv.slice(2));
  if (parsed.help) {
    process.stdout.write(
      `${USAGE}\n` +
        "Experimental thread-bridge entrypoint (npm run bridge):\n" +
        "  Uses the same options, auto v3.0.5 detection only, and stages a game worker thread via V3-A/V3-B.\n" +
        "  Requires auto selection of MK8DX 3.0.5 (do not pass an explicit --version profile).\n" +
        "  Environment MK8DX_BRIDGE_MODE: diagnostic (default; two applets around GetEntryType), fs-loop or show-only.\n"
    );
    return;
  }
  if (parsed.listVersions) {
    process.stdout.write(`${formatVersionList()}\n`);
    return;
  }
  if (parsed.version !== "auto") {
    throw new Error(
      `The v3.0.5 thread-bridge prototype uses the auto leak/selection flow; omit --version or pass --version auto ` +
        `(got --version ${parsed.version}).`
    );
  }
  const mode = resolveBridgeMode();
  const options = resolveOptions(parsed);
  const logger = new ConsoleLogger(options.verbose);
  logger.info(
    `[bridge] experimental MK8DX 3.0.5 game-thread/ROP bridge prototype mode=${mode} (production CLI unchanged)`
  );
  for (const warning of options.warnings) {
    logger.info(`[info] ${warning}`);
  }
  await runExploitAuto(options, logger, {
    sendV3Display: (options, profile, socketB, mainBase, logger, stageLabel, delayFn) =>
      sendV305ThreadBridgePackets(options, profile, socketB, mainBase, logger, stageLabel, delayFn, mode),
    v3DisplayDescription:
      `staging v3.0.5 thread object/contexts/vtable/${mode} ROP in scratch via V3-A clean writes then a V3-B ` +
      "thread-launch call to main+0x573a90",
    v3DoneDescription:
      `v3.0.5 thread bridge milestone 2 (${mode}) staged and launched (V3-B returned cleanly to update); see the ` +
      "worker-chain success criterion in the thread-launch log line",
    enforceDisplayProfile: (profile) => {
      if (profile.id !== "3.0.5" || profile.chain !== "v304-b1-rop") {
        throw new Error(
          `The thread-bridge prototype only supports MK8DX 3.0.5 (auto selected profile ${profile.id}, ` +
            `chain ${profile.chain}); refusing to run the v3-only bridge offsets.`
        );
      }
    }
  });
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`error: ${message}`);
  process.exitCode = 1;
});
