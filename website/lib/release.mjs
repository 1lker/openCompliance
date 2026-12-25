// The newest released version in CHANGELOG.md, such as "0.1.3". The site describes and installs it.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const changelog = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "..", "CHANGELOG.md"), "utf8");
export const release = changelog.match(/^## (\d+\.\d+\.\d+) \(/m)?.[1];
if (!release) throw new Error("CHANGELOG.md has no released version heading");

// Whether `version` ("0.1.4") is released, that is no newer than the release.
export function released(version) {
  const parts = (v) => v.split(".").map(Number);
  const [a, b] = [parts(version), parts(release)];
  for (let i = 0; i < 3; i += 1) if (a[i] !== b[i]) return a[i] < b[i];
  return true;
}

// Whether a release newer than `version` is out. What main gained after a release is described only
// from then on, whatever number the next release gets.
export const releasedAfter = (version) => version !== release && released(version);
