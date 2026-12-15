import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { copyFile, mkdir, readdir } from "node:fs/promises";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = fileURLToPath(new URL("../", import.meta.url));
const licenses = new URL("../dist/licenses/", import.meta.url);

function listProdLicenses() {
  const args = ["licenses", "list", "--prod", "--json"];
  const options = { cwd: webRoot, encoding: "utf8" };
  const npmExecPath = process.env.npm_execpath;

  if (npmExecPath && existsSync(npmExecPath)) {
    const entry = basename(npmExecPath);
    if (/^pnpm\.[cm]?js$/i.test(entry)) {
      return execFileSync(process.execPath, [npmExecPath, ...args], options);
    }
    if (process.platform === "win32" && /^pnpm\.exe$/i.test(entry)) {
      return execFileSync(npmExecPath, args, options);
    }
  }
  if (process.platform === "win32") {
    return execFileSync(
      process.env.ComSpec || "cmd.exe",
      ["/d", "/s", "/c", "pnpm", ...args],
      options,
    );
  }
  return execFileSync("pnpm", args, options);
}

const listed = JSON.parse(listProdLicenses());

await mkdir(licenses, { recursive: true });
await copyFile(
  new URL("../node_modules/@astryxdesign/theme-neutral/fonts/figtree.LICENSE.txt", import.meta.url),
  new URL("figtree.txt", licenses),
);

for (const { name, paths } of Object.values(listed).flat()) {
  if (name.startsWith("@astryxdesign/") || name === "@stylexjs/stylex") continue;
  if (name.startsWith("@types/") || name === "csstype") continue;

  for (const [index, path] of paths.entries()) {
    const files = await readdir(path);
    const file = files.find((entry) => /^licen[cs]e(?:\.|$)/i.test(entry));
    if (!file) throw new Error(`Missing license for ${name}`);

    const stem = name.replaceAll("/", "-").replace(/^@/, "");
    const suffix = paths.length === 1 ? "" : `-${index + 1}`;
    await copyFile(join(path, file), new URL(`${stem}${suffix}.txt`, licenses));
  }
}
