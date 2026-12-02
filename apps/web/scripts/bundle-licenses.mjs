import { execFileSync } from "node:child_process";
import { copyFile, mkdir, readdir } from "node:fs/promises";
import { join } from "node:path";

const licenses = new URL("../dist/licenses/", import.meta.url);
const listed = JSON.parse(execFileSync("pnpm", ["licenses", "list", "--prod", "--json"], {
  cwd: new URL("../", import.meta.url),
  encoding: "utf8",
}));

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
