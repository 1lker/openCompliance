// When each documentation file and page source last changed, from the repository's history.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// Fetching the history takes seconds; a hung connection must not hold the build.
const GIT_TIMEOUT_MS = 60_000;
const repository = fileURLToPath(new URL("../..", import.meta.url));
const git = (...args) =>
  execFileSync("git", args, { cwd: repository, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: GIT_TIMEOUT_MS, env: { ...process.env, TZ: "UTC" } });

// Vercel clones only the latest commits, where every older file would look as new as the oldest of
// them. So the rest of the history is fetched first, without file contents. Without the history
// (an offline build, a source archive) no date is known, and the map is empty rather than wrong.
export function lastChanged(repo) {
  const dates = new Map();
  try {
    if (git("rev-parse", "--is-shallow-repository").trim() === "true") {
      if (process.env.OC_SITE_OFFLINE) return dates;
      git("fetch", "--quiet", "--unshallow", "--filter=blob:none", `${repo}.git`, git("rev-parse", "HEAD").trim());
    }
    let date;
    // The newest commit comes first, so the first date seen for a file is its last change.
    for (const line of git("log", "--no-renames", "--date=format-local:%Y-%m-%d", "--format=@%cd", "--name-only", "--", "docs", "website/pages").split("\n")) {
      if (line.startsWith("@")) date = line.slice(1);
      else if (line && !dates.has(line)) dates.set(line, date);
    }
  } catch {
    console.warn("No repository history: sitemap.xml leaves out the dates it cannot know.");
  }
  return dates;
}
