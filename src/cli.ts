#!/usr/bin/env node
import { runExploitV400 } from "./versions/v400/exploit.ts";
import { runExploitV401 } from "./versions/v401/exploit.ts";
import { runExploitV304 } from "./versions/v304/exploit.ts";
import { runExploitV305 } from "./versions/v305/exploit.ts";
import { runExploitAuto } from "./versions/auto.ts";
import { ConsoleLogger } from "./core/logger.ts";
import { parseCliArgs, resolveOptions, USAGE } from "./options.ts";
import { formatVersionList, getVersionProfile } from "./versions/index.ts";

async function main(): Promise<void> {
  const parsed = parseCliArgs(process.argv.slice(2));
  if (parsed.help) {
    process.stdout.write(USAGE);
    return;
  }
  if (parsed.listVersions) {
    process.stdout.write(`${formatVersionList()}\n`);
    return;
  }
  const options = resolveOptions(parsed);
  const logger = new ConsoleLogger(options.verbose);
  for (const warning of options.warnings) {
    logger.info(`[info] ${warning}`);
  }
  if (options.version === "auto") {
    await runExploitAuto(options, logger);
    return;
  }
  const profile = getVersionProfile(options.version);
  if (profile.chain === "v304-b1-rop") {
    if (profile.id === "3.0.5") {
      await runExploitV305(options, logger, profile);
    } else {
      await runExploitV304(options, logger, profile);
    }
  } else if (profile.id === "4.0.1") {
    await runExploitV401(options, logger, profile);
  } else {
    await runExploitV400(options, logger, profile);
  }
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`error: ${message}`);
  process.exitCode = 1;
});
