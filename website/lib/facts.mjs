// Numbers and the release the public pages state, kept in one place so no page contradicts another.
// The release is the newest released heading in CHANGELOG.md; the install commands pin it, so the
// files a reader clones and the image they run come from the same release. Counts that the
// repository holds as data are read from it; update the others when a release changes them.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { release } from "./release.mjs";
import { frameworks } from "./frameworks.mjs";

const repository = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const json = (path) => JSON.parse(readFileSync(join(repository, path), "utf8"));

export const facts = {
  release,
  frameworks: frameworks.length,
  // Connectors and file imports on Connectors: one setup guide each in docs/connectors, plus Prowler.
  connectors: 57,
  starterControls: json("apps/api/starter-controls/library.json").entries.length,
  policyTemplates: json("apps/api/policy-templates/policy-templates.json").templates.length,
  starterRisks: json("apps/api/starter-risks/library.json").entries.length,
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
