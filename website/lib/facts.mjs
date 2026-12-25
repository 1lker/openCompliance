// Numbers and the release the public pages state, kept in one place so no page contradicts another.
// The release is the newest released heading in CHANGELOG.md; the install commands pin it, so the
// files a reader clones and the image they run come from the same release. Counts that the
// repository holds as data are read from it, less what main gained after the last release: the install
// commands do not install that yet.
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { release, releasedAfter } from "./release.mjs";
import { frameworks } from "./frameworks.mjs";

const repository = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const json = (path) => JSON.parse(readFileSync(join(repository, path), "utf8"));

// One setup guide per connector. People joins has a guide too, but it reads files a person uploads.
const connectorGuides = readdirSync(join(repository, "docs/connectors"))
  .filter((file) => file.endsWith("-setup.md") && file !== "people-joins-setup.md");

// Connectors and policy templates merged after a release, under the version of that release. Add a
// new one here; delete an entry once a newer release is out.
const mergedAfter = {
  "0.3.1": { connectors: ["hetzner-setup.md", "terraform-setup.md", "hibob-setup.md"], policyTemplates: ["artificial-intelligence-policy"] },
};
const unreleased = (kind) =>
  Object.entries(mergedAfter).flatMap(([version, added]) => (releasedAfter(version) ? [] : added[kind]));
const shipped = (kind, names) => {
  const waiting = unreleased(kind);
  const unknown = waiting.find((name) => !names.includes(name));
  if (unknown) throw new Error(`${unknown} is listed as merged after a release, but the repository does not have it`);
  return names.length - waiting.length;
};

export const facts = {
  release,
  frameworks: frameworks.length,
  connectors: shipped("connectors", connectorGuides),
  starterControls: json("apps/api/starter-controls/library.json").entries.length,
  policyTemplates: shipped(
    "policyTemplates",
    json("apps/api/policy-templates/policy-templates.json").templates.map(({ id }) => id),
  ),
  starterRisks: json("apps/api/starter-risks/library.json").entries.length,
};

// The frameworks a sentence names before "and N more".
const named = ["SOC 2", "ISO 27001", "GDPR", "HIPAA", "the EU AI Act"];
export const namedFrameworks = `${named.join(", ")} and ${facts.frameworks - named.length} more frameworks`;

// Runs the published image of the release, with the Compose files of the same release.
export const installCommands = `git clone --depth 1 --branch v${release} https://github.com/1lker/openCompliance.git
cd openCompliance
scripts/setup.sh
docker compose up -d --wait`;
