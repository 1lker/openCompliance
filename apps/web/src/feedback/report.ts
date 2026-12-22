import { viewPaths } from "../routes/paths";
import type { WorkspaceView } from "../workspace-session/types";

export const FEEDBACK_KINDS = ["bug", "idea", "question", "security"] as const;
export type FeedbackKind = (typeof FEEDBACK_KINDS)[number];

/**
 * What the app fills in, and all it fills in. The report is public, so nothing here may tell whose installation or
 * record it is about: no address, workspace, title, record ID, search or error text.
 */
export type ReportDetails = {
  /** The server's release, once it is known. */
  version?: string;
  /** The page's fixed path (`/controls`), never the address in the browser, which may name a record. */
  page?: string;
  /** The browser's name and major version with the system's name, never the whole user agent. */
  browser?: string;
  language: string;
};

const REPOSITORY = "https://github.com/1lker/openCompliance";

/** The discussion category of each kind that opens a discussion, by its slug on GitHub. */
const DISCUSSION_CATEGORY = { idea: "ideas", question: "q-a" } as const;

/** Browsers by the mark they alone add to the user agent; Chrome and Safari come last, since others repeat theirs. */
const BROWSERS = [
  [/(?:Edg|EdgA|EdgiOS)\/(\d+)/, "Edge"],
  [/OPR\/(\d+)/, "Opera"],
  [/SamsungBrowser\/(\d+)/, "Samsung Internet"],
  [/(?:Firefox|FxiOS)\/(\d+)/, "Firefox"],
  [/(?:Chrome|CriOS)\/(\d+)/, "Chrome"],
  [/Version\/(\d+).*Safari\//, "Safari"],
] as const;

const SYSTEMS = [
  [/iPhone|iPad/, "iOS"],
  [/Android/, "Android"],
  [/Macintosh/, "macOS"],
  [/Windows/, "Windows"],
  [/CrOS/, "ChromeOS"],
  [/Linux/, "Linux"],
] as const;

function browserName(agent: string): string | undefined {
  for (const [pattern, name] of BROWSERS) {
    const major = pattern.exec(agent)?.[1];
    if (!major) continue;
    // An iPad asks for desktop pages by default and then names itself a Mac; no Mac has a touch screen.
    const isIpad = /Macintosh/.test(agent) && navigator.maxTouchPoints > 1;
    const system = isIpad ? "iOS" : SYSTEMS.find(([mark]) => mark.test(agent))?.[1];
    return system ? `${name} ${major} on ${system}` : `${name} ${major}`;
  }
  return undefined;
}

export function reportDetails(view: WorkspaceView | undefined, language: string, version?: string): ReportDetails {
  return { version, page: view && viewPaths[view], browser: browserName(navigator.userAgent), language };
}

/**
 * The GitHub page for this kind of report with the details filled in, which the member completes and sends there.
 * The field names of a bug report are the `id`s in `.github/ISSUE_TEMPLATE/bug_report.yml`. A released version keeps
 * opening these addresses, so a renamed field, form or category breaks the installations that still run it.
 */
export function reportHref(kind: FeedbackKind, details: ReportDetails): string {
  if (kind === "security") return `${REPOSITORY}/security/advisories/new`;
  const { version, page, browser, language } = details;
  const context = [page && `Page ${page}`, browser, `language ${language}`].filter(Boolean).join(", ");
  if (kind === "bug") {
    const fields = new URLSearchParams({ template: "bug_report.yml", ...(version && { version }), context });
    return `${REPOSITORY}/issues/new?${fields}`;
  }
  const body = `\n\n\n---\n${version ? `Version ${version}. ` : ""}${context}`;
  return `${REPOSITORY}/discussions/new?${new URLSearchParams({ category: DISCUSSION_CATEGORY[kind], body })}`;
}
