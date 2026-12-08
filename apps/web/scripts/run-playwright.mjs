#!/usr/bin/env node
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = fileURLToPath(new URL("../", import.meta.url));
const require = createRequire(import.meta.url);
const pkgPath = require.resolve("@playwright/test/package.json");
const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
const binEntry = typeof pkg.bin === "string" ? pkg.bin : pkg.bin?.playwright;

if (typeof binEntry !== "string" || binEntry.length === 0) {
  throw new Error(`Could not resolve Playwright CLI entry from ${pkgPath}`);
}

const cliPath = resolve(dirname(pkgPath), binEntry);
const rawArgs = process.argv.slice(2);
const args = rawArgs[0] === "--" ? rawArgs.slice(1) : rawArgs;

const skipDefaultProject = args.some(
  (arg) =>
    arg === "--project"
    || arg.startsWith("--project=")
    || arg === "-h"
    || arg === "--help"
    || arg === "-V"
    || arg === "--version",
);

const cliArgs = skipDefaultProject
  ? ["test", ...args]
  : ["test", "--project=chromium-1440", ...args];

const child = spawn(process.execPath, [cliPath, ...cliArgs], {
  cwd: webRoot,
  stdio: "inherit",
});

// Let terminal Ctrl-C reach Playwright directly so it can close browsers and vite preview cleanly.
process.on("SIGINT", () => {});
process.on("SIGTERM", () => {
  if (!child.killed) child.kill("SIGTERM");
});

child.on("error", (error) => {
  console.error(error);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.removeAllListeners(signal);
    if (process.platform === "win32") {
      process.exit(1);
    }
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
