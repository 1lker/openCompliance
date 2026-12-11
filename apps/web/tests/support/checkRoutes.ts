import type { Page, Route } from "@playwright/test";

type MockCheck = {
  id: string;
  checkedAt: string;
  source?: { provider?: string; ruleId?: string | null; targetName?: string | null } | null;
} & Record<string, unknown>;
type ChecksBody = { access?: unknown; checks: MockCheck[] };
type RouteHandler = (route: Route) => unknown;

/** Summaries per page; the server's default when a request names no `limit`. */
export const MOCK_PAGE_SIZE = 25;

const summaryRoute = "**/api/check-summaries*";
const detailRoute = /\/api\/checks\/[^/?]+$/;
const mockedPages = new WeakSet<Page>();

function toSummary(check: MockCheck) {
  const { id, title, repository, checkedAt, status, source, selfReported } = check;
  return {
    id, title, repository, checkedAt, status,
    ...(source?.provider ? { provider: source.provider } : {}),
    ...(selfReported ? { selfReported } : {}),
  };
}

/** The page of `body.checks` the request asks for, shaped like `/api/check-summaries`. */
export function checkSummaryPage(body: ChecksBody, requestUrl: string) {
  const params = new URL(requestUrl).searchParams;
  const limit = Number(params.get("limit") ?? MOCK_PAGE_SIZE);
  const search = params.get("search")?.trim().toLowerCase();
  const results = params.get("result")?.split(",");
  const providers = params.get("provider")?.split(",");
  const repository = params.get("repository")?.trim().toLowerCase();
  const afterId = params.get("afterId");
  const matching = body.checks.filter((check) => (
    (!search || [check.title, check.repository, check.id, check.source?.ruleId, check.source?.targetName].some(
      (text) => typeof text === "string" && text.toLowerCase().includes(search),
    ))
    && (!results || results.includes(String(check.status)))
    && (!providers || (typeof check.source?.provider === "string" && providers.includes(check.source.provider)))
    && (!repository || [check.repository, check.source?.targetName].some(
      (text) => typeof text === "string" && text.toLowerCase() === repository,
    ))
  ));
  const start = afterId === null ? 0 : matching.findIndex((check) => check.id === afterId) + 1;
  const checks = matching.slice(start, start + limit);
  const last = checks.at(-1);
  const more = start + limit < matching.length;
  return {
    ...(body.access !== undefined ? { access: body.access } : {}),
    checks: checks.map(toSummary),
    nextCursor: more && last ? { checkedAt: last.checkedAt, id: last.id } : null,
  };
}

function bodyOf(options: Parameters<Route["fulfill"]>[0]): ChecksBody | undefined {
  const parsed = options?.json ?? (typeof options?.body === "string" ? safeParse(options.body) : undefined);
  return parsed && typeof parsed === "object" && Array.isArray((parsed as ChecksBody).checks)
    ? parsed as ChecksBody
    : undefined;
}

function safeParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * Serves the checks a spec lists through the paged routes the web app reads: a handler that fulfills
 * `{ access, checks }` answers `/api/check-summaries` with the requested page, and `/api/checks/{id}`
 * answers from the list most recently fulfilled. Other responses (errors, sign-in) pass through.
 */
export async function routeChecks(page: Page, handler: RouteHandler) {
  let latest: ChecksBody | undefined;
  mockedPages.add(page);
  await page.route(summaryRoute, (route) => {
    const paged = new Proxy(route, {
      get(target, property) {
        if (property !== "fulfill") {
          const value = Reflect.get(target, property, target);
          return typeof value === "function" ? value.bind(target) : value;
        }
        return (options: Parameters<Route["fulfill"]>[0]) => {
          const body = bodyOf(options);
          if (!body || (options?.status ?? 200) !== 200) return target.fulfill(options);
          latest = body;
          const { json: _json, body: _body, ...rest } = options ?? {};
          return target.fulfill({ ...rest, json: checkSummaryPage(body, target.request().url()) });
        };
      },
    });
    return handler(paged);
  });
  await page.route(detailRoute, (route) => {
    const id = decodeURIComponent(new URL(route.request().url()).pathname.split("/").pop() ?? "");
    const check = latest?.checks.find((candidate) => candidate.id === id);
    if (!check) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { ...(latest?.access !== undefined ? { access: latest.access } : {}), check } });
  });
}

/** Removes the routes `routeChecks` added. */
export async function unrouteChecks(page: Page) {
  await page.unroute(summaryRoute);
  await page.unroute(detailRoute);
  mockedPages.delete(page);
}
