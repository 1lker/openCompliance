import { execFile } from "node:child_process";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { setTimeout } from "node:timers/promises";
import { promisify } from "node:util";

const run = promisify(execFile);
const planPath = new URL("../apps/web/public/roadmap.json", import.meta.url);
const snapshotDir = new URL("../.local/roadmap/", import.meta.url);
const snapshotPath = new URL("progress.json", snapshotDir);

const checkStates = new Map([
  ["SUCCESS", "passing"],
  ["FAILURE", "failing"],
  ["ERROR", "failing"],
  ["EXPECTED", "pending"],
  ["PENDING", "pending"],
]);

async function sync() {
  const plan = JSON.parse(await readFile(planPath, "utf8"));
  const repository = /^([a-z\d-]+)\/([a-z\d_.-]+)$/i.exec(plan.repository);
  if (!repository) throw new Error("Roadmap repository must be in owner/name form.");

  const numbers = [...new Set(plan.milestones.flatMap(({ items }) => items.flatMap((item) => {
    const { pullRequest, relatedPullRequests = [] } = item;
    if (!Array.isArray(relatedPullRequests)) {
      throw new Error("Roadmap relatedPullRequests must be an array.");
    }
    return pullRequest === undefined ? relatedPullRequests : [pullRequest, ...relatedPullRequests];
  })))];
  if (numbers.some((number) => !Number.isInteger(number) || number < 1 || number > 2_147_483_647)) {
    throw new Error("Roadmap pull request numbers must be positive GraphQL integers.");
  }

  const pullRequests = numbers.length ? await fetchPullRequests(repository, numbers) : {};
  const count = Object.keys(pullRequests).length;
  if (count === 0 && numbers.length > 0) {
    throw new Error("GitHub returned no data for the tracked pull requests.");
  }
  if (count < numbers.length) {
    const previous = await readSnapshot();
    const missing = numbers.find((number) =>
      !Object.hasOwn(pullRequests, number) &&
      matchesPullRequestUrl(previous?.pullRequests?.[number]?.url, repository[0], number),
    );
    if (missing !== undefined) {
      throw new Error(`GitHub did not return previously published pull request #${missing}.`);
    }
  }

  await mkdir(snapshotDir, { recursive: true });
  const temporary = new URL(`.progress-${randomUUID()}.tmp`, snapshotDir);
  try {
    const snapshot = { syncedAt: new Date().toISOString(), pullRequests };
    await writeFile(temporary, JSON.stringify(snapshot) + "\n", { flag: "wx", mode: 0o644 });
    await rename(temporary, snapshotPath);
  } finally {
    await rm(temporary, { force: true });
  }
  console.log(`Synced ${count} of ${numbers.length} pull requests to .local/roadmap/progress.json.`);
}

async function readSnapshot() {
  try {
    return JSON.parse(await readFile(snapshotPath, "utf8"));
  } catch (error) {
    if (error.code === "ENOENT" || error instanceof SyntaxError) return null;
    throw error;
  }
}

function matchesPullRequestUrl(url, repository, number) {
  return typeof url === "string" &&
    url.toLowerCase() === `https://github.com/${repository.toLowerCase()}/pull/${number}`;
}

async function fetchPullRequests([repository, owner, name], numbers) {
  const aliases = new Map(numbers.map((number) => [`pr${number}`, number]));
  const selection = [...aliases].map(([alias, number]) => `
    ${alias}: pullRequest(number: ${number}) {
      number state isDraft url
      commits(last: 1) { nodes { commit { statusCheckRollup { state } } } }
    }
  `).join("");
  const query = `query($owner: String!, $name: String!) {
    repository(owner: $owner, name: $name) { ${selection} }
  }`;

  let stdout;
  let queryFailure;
  try {
    ({ stdout } = await run("gh", [
      "api", "graphql", "--hostname", "github.com",
      "-f", `query=${query}`, "-f", `owner=${owner}`, "-f", `name=${name}`,
    ], { timeout: 25_000, env: { ...process.env, GH_PROMPT_DISABLED: "1" } }));
  } catch (error) {
    if (error.code === "ENOENT") throw new Error("GitHub CLI (gh) is required on the host.");
    queryFailure = new Error("GitHub query failed or timed out. Check gh auth status on the host.");
    if (error.code !== 1 || !error.stdout) throw queryFailure;
    stdout = error.stdout;
  }

  const payload = JSON.parse(stdout);
  const records = payload.data?.repository;
  if (!records) throw queryFailure || new Error("GitHub did not return the roadmap repository.");

  const missing = new Set();
  for (const error of payload.errors ?? []) {
    const [field, alias] = error.path ?? [];
    if (error.type !== "NOT_FOUND" || error.path?.length !== 2 ||
      field !== "repository" || !aliases.has(alias) || records[alias] !== null) {
      throw queryFailure || new Error("GitHub returned an unexpected roadmap error.");
    }
    missing.add(alias);
  }
  if (queryFailure && missing.size === 0) throw queryFailure;

  const entries = [];
  for (const [alias, number] of aliases) {
    if (missing.has(alias)) continue;
    const pr = records[alias];
    const rollup = pr?.commits?.nodes?.[0]?.commit?.statusCheckRollup;
    const checks = rollup === null ? "none" : checkStates.get(rollup?.state);
    if (
      pr?.number !== number || !["OPEN", "CLOSED", "MERGED"].includes(pr.state) ||
      typeof pr.isDraft !== "boolean" || !matchesPullRequestUrl(pr.url, repository, number) ||
      !checks
    ) {
      throw new Error(`GitHub returned incomplete data for pull request #${number}.`);
    }
    entries.push([number, { state: pr.state, draft: pr.isDraft, url: pr.url, checks }]);
  }
  return Object.fromEntries(entries);
}

const args = process.argv.slice(2);
if (args.length === 0) {
  try {
    await sync();
  } catch (error) {
    console.error(`Roadmap sync: ${error.message}`);
    process.exitCode = 1;
  }
} else if (args.length === 1 && args[0] === "--watch") {
  while (true) {
    try {
      await sync();
    } catch (error) {
      console.error(`Roadmap sync: ${error.message} Keeping the last snapshot.`);
    }
    await setTimeout(60_000);
  }
} else {
  console.error("Usage: node scripts/sync-roadmap.mjs [--watch]");
  process.exitCode = 1;
}
