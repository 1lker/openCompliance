import type { Page, Route } from "@playwright/test";
import type { NotCovered, Repository, RepositoryReport } from "../../src/github-connection/repositories";
import { person } from "./people";

export const repositoriesPath = "**/api/connectors/github/repositories";
export const settingsTestsPath = "**/api/connectors/github/tests";

export const scope = { workspaceId: "example", memberId: "operator" };

const window = {
  from: "2026-11-01T00:00:00Z",
  until: "2026-11-02T00:00:00Z",
  recordedAt: "2026-11-02T08:10:00Z",
  complete: true,
  reason: null,
};

/** A repository the installation reaches, undecided until the overrides say otherwise. */
export function repository(repositoryId: string, fullName: string, overrides: Partial<Repository> = {}): Repository {
  return {
    repositoryId,
    fullName,
    previousNames: [],
    accessible: true,
    archived: false,
    decision: null,
    scopeEntry: null,
    reason: null,
    decidedBy: null,
    decidedAt: null,
    decidedAtUpgrade: false,
    coverage: null,
    checkpoint: null,
    lastWindow: null,
    health: null,
    ...overrides,
  };
}

/** A selected repository with a complete last window. */
export function selected(repositoryId: string, fullName: string, overrides: Partial<Repository> = {}): Repository {
  return repository(repositoryId, fullName, {
    decision: "selected",
    scopeEntry: { id: "22", name: "Production" },
    decidedBy: person("operator", "Priya Shah"),
    decidedAt: "2026-12-01T09:00:00Z",
    coverage: "complete",
    checkpoint: window.until,
    lastWindow: window,
    health: "healthy",
    ...overrides,
  });
}

export function notCovered(item: Repository, change: NotCovered["change"], previousName: string | null = null): NotCovered {
  return { repositoryId: item.repositoryId, fullName: item.fullName, change, previousName };
}

/** The report for a list of repositories; the roll-up counts the list, as the server does. */
export function reportOf(repositories: Repository[], uncovered: NotCovered[] = []): RepositoryReport {
  const chosen = repositories.filter((item) => item.decision === "selected");
  return {
    ...scope,
    rollUp: {
      complete: chosen.filter((item) => item.coverage === "complete").length,
      selected: chosen.length,
      notCovered: uncovered.length,
    },
    lastVerifiedAt: "2026-12-02T08:00:00Z",
    repositories,
    notCovered: uncovered,
  };
}

/** Five repositories: three selected and complete, two that nobody decided yet. */
export function fiveRepositories() {
  const sandbox = repository("104", "example/sandbox");
  const legacy = repository("105", "example/legacy-tools");
  return reportOf(
    [selected("101", "example/billing"), selected("102", "example/dispatch"), selected("103", "example/ledger"), legacy, sandbox],
    [notCovered(legacy, "undecided"), notCovered(sandbox, "undecided")],
  );
}

/** Serves the report, and no settings test results yet; returns how many times the report was read. */
export async function routeRepositories(page: Page, serve: () => RepositoryReport | ((route: Route) => unknown) = fiveRepositories) {
  let reads = 0;
  await page.route(settingsTestsPath, (route) => route.fulfill({
    json: { ...scope, installationId: "2", githubUrl: "https://github.com", repositories: [], organization: null, missingPermissions: [], lastRunAt: null, dependabotFeed: { enabled: false, readAt: null, readState: null, unratedCount: null, waitingCount: null } },
  }));
  await page.route(repositoriesPath, (route) => {
    reads += 1;
    const body = serve();
    return typeof body === "function" ? body(route) : route.fulfill({ json: body });
  });
  return () => reads;
}

/** The GitHub screen is a signed-in view: these specs open it as the workspace's operator. */
export async function routeOperatorSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...scope, role: "operator" } }));
}
