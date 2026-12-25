import { queryOptions } from "@tanstack/react-query";
import { ApiError } from "../shared/apiError";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";

/** The changelog the server was released with. It is a file of the app itself, so it needs no internet access. */
const CHANGELOG_PATH = "/changelog.md";
/** A server without the file answers with the app's page, which does not start like this. */
const TITLE = "# Changelog";
const REPOSITORY = "https://github.com/1lker/openCompliance";
export const RELEASES_URL = `${REPOSITORY}/releases`;

const RELEASE_HEADING = /^## (\d+\.\d+\.\d+) \((\d{4}-\d{2}-\d{2})\)$/;
const FENCE = /^\s*(?:```|~~~)/;
/** A line that starts a block of its own: a list item, a heading, a quote or a table row. */
const BLOCK_START = /^\s*(?:[-*+] |\d+\. |#|>|\|)/;
/** A link to a file of the repository, or to a heading of the changelog itself. */
const REPOSITORY_LINK = /\]\((?![a-z]+:)([^)\s]+)\)/g;

/** One release's notes. `version` and `day` are absent for what is not released yet, which only a build of main holds. */
export type ReleaseNotes = { version?: string; day?: string; notes: string };

/** Joins the lines the file wraps at 120 characters, because the reader's text keeps every line break. */
function unwrap(lines: readonly string[]): string {
  const joined: string[] = [];
  let fenced = false;
  let continues = false;
  for (const line of lines) {
    const fence = FENCE.test(line);
    if (continues && !fence && line.trim() !== "" && !BLOCK_START.test(line)) {
      joined[joined.length - 1] += ` ${line.trim()}`;
      continue;
    }
    joined.push(line);
    if (fence) fenced = !fenced;
    continues = !fenced && !fence && line.trim() !== "" && !/^\s*[#|]/.test(line);
  }
  return joined.join("\n").trim();
}

/** Points the file's own links at the repository as it was at that release. */
function withFullLinks(notes: string, version: string | undefined): string {
  const base = `${REPOSITORY}/blob/${version ? `v${version}` : "main"}`;
  return notes.replace(REPOSITORY_LINK, (_, target: string) => `](${base}/${target.startsWith("#") ? "CHANGELOG.md" : ""}${target})`);
}

/** The releases of the changelog in the file's order, newest first; a part with no notes is left out. */
function readChangelog(text: string): ReleaseNotes[] {
  const parts: { heading: string; lines: string[] }[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("## ")) parts.push({ heading: line.trim(), lines: [] });
    else parts.at(-1)?.lines.push(line);
  }
  return parts.flatMap(({ heading, lines }) => {
    const [, version, day] = RELEASE_HEADING.exec(heading) ?? [];
    const notes = withFullLinks(unwrap(lines), version);
    return notes ? [{ version, day, notes }] : [];
  });
}

async function loadChangelog(signal: AbortSignal): Promise<ReleaseNotes[]> {
  // The file has no cache rule of its own: ask the server again, or an update could keep showing the old notes.
  const response = await fetch(CHANGELOG_PATH, { signal, cache: "no-cache" });
  if (!response.ok) throw new ApiError(response.status);
  const text = await response.text();
  if (!text.startsWith(TITLE)) throw new Error("The server has no changelog");
  return readChangelog(text);
}

/** The file does not change while the page is open. */
export const changelogQuery = queryOptions({
  queryKey: ["changelog"],
  queryFn: ({ signal }) => loadChangelog(withRequestTimeout(signal)),
  staleTime: STALE_TIME.never,
  retry: false,
});
