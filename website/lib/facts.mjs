// Numbers and the release the public pages state, kept in one place so no page contradicts another.
// The release is the newest released heading in CHANGELOG.md; the install commands pin it, so the
// files a reader clones and the image they run come from the same release. Update the counts when a
// release changes them.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { frameworks } from "./frameworks.mjs";

const changelog = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "..", "CHANGELOG.md"), "utf8");
const release = changelog.match(/^## (\d+\.\d+\.\d+) \(/m)?.[1];
if (!release) throw new Error("CHANGELOG.md has no released version heading");

export const facts = {
  release,
  frameworks: frameworks.length,
  connectors: 43,
  starterControls: 171,
  policyTemplates: 29,
  starterRisks: 58,
};

// The frameworks a sentence names before "and N more".
const named = ["SOC 2", "ISO 27001", "GDPR", "HIPAA", "the EU AI Act"];
export const namedFrameworks = `${named.join(", ")} and ${facts.frameworks - named.length} more frameworks`;

// Runs the published image of the release, with the Compose files of the same release.
export const installCommands = `git clone --depth 1 --branch v${release} https://github.com/1lker/openCompliance.git
cd openCompliance
export OPEN_COMPLIANCE_VERSION=${release}
export OPEN_COMPLIANCE_POSTGRES_PASSWORD=$(openssl rand -hex 24)
docker compose -f compose.yaml -f compose.image.yaml up -d`;
