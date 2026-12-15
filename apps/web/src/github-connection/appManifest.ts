import { workspaceHref } from "../routes/paths";
import { isNonEmptyString, isRecord } from "../shared/decoders";
import { connectorRequest } from "./request";
import type { RepositoryScope } from "./repositories";

export const MANIFEST_PATH = "/api/connectors/github/app-manifest";
/** Where GitHub sends the operator back with the one-time code: this screen. */
export const RETURN_VIEW = workspaceHref("github");
/** The `state` this browser sent with the manifest, to recognise GitHub's return. */
const STATE_KEY = "open-compliance.github-app-manifest-state";

export type CreatedApp = {
  appId: string;
  slug: string;
  name: string;
  htmlUrl: string;
  owner: string | null;
  privateKey: string;
};

/** An organization login as GitHub accepts it, or empty for a personal account. */
export function validOwner(owner: string): boolean {
  return owner === "" || /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/.test(owner);
}

/**
 * Builds the GitHub App manifest for this installation's origin, omitting `hook_attributes` because Open
 * Compliance does not use GitHub webhooks and GitHub rejects private or loopback webhook URLs even when inactive.
 */
export function buildAppManifest(
  shipped: Record<string, unknown>,
  name: string,
  origin: string,
): Record<string, unknown> {
  const manifest: Record<string, unknown> = {
    ...shipped,
    name,
    url: origin,
    redirect_url: `${origin}${RETURN_VIEW}`,
  };
  delete manifest.hook_attributes;
  return manifest;
}

/**
 * Sends the operator to GitHub with the shipped manifest, named and pointed back at this installation. GitHub
 * creates the App with exactly the manifest's read-only permissions and no webhook, then returns here with a code.
 */
export async function startAppCreation(owner: string, name: string, signal: AbortSignal): Promise<void> {
  const payload = await connectorRequest(MANIFEST_PATH, { signal });
  if (!isRecord(payload) || !isRecord(payload.manifest)) throw new Error("Invalid GitHub App manifest");
  const manifest = buildAppManifest(payload.manifest, name, window.location.origin);
  const state = crypto.randomUUID();
  sessionStorage.setItem(STATE_KEY, state);
  const base = owner
    ? `https://github.com/organizations/${encodeURIComponent(owner)}/settings/apps/new`
    : "https://github.com/settings/apps/new";
  const form = document.createElement("form");
  form.method = "post";
  form.action = `${base}?state=${encodeURIComponent(state)}`;
  form.hidden = true;
  const field = document.createElement("input");
  field.type = "hidden";
  field.name = "manifest";
  field.value = JSON.stringify(manifest);
  form.append(field);
  document.body.append(form);
  form.submit();
}

/**
 * GitHub's return to this screen in the screen's search, when the state matches the one this browser sent, and
 * the search without GitHub's parameters for the screen to replace the address with.
 */
export function manifestReturn(search: string): {
  returned: { code: string } | { mismatch: true } | undefined;
  rest: string;
} {
  const params = new URLSearchParams(search);
  const code = params.get("code");
  if (!code) return { returned: undefined, rest: search };
  const state = params.get("state");
  const expected = sessionStorage.getItem(STATE_KEY);
  sessionStorage.removeItem(STATE_KEY);
  params.delete("code");
  params.delete("state");
  const returned = expected !== null && state === expected && /^[A-Za-z0-9]{1,64}$/.test(code)
    ? { code }
    : { mismatch: true as const };
  return { returned, rest: `?${params.toString()}` };
}

/** Validates that a GitHub App page URL uses the strict `https://github.com/apps/<slug>` origin and path. */
export function validGitHubAppUrl(raw: string): string | null {
  if (raw.includes("..")) return null;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (
    parsed.origin !== "https://github.com"
    || parsed.username !== ""
    || parsed.password !== ""
    || parsed.search !== ""
    || parsed.hash !== ""
  ) {
    return null;
  }
  const path = parsed.pathname.endsWith("/") ? parsed.pathname.slice(0, -1) : parsed.pathname;
  if (!/^\/apps\/[A-Za-z0-9_-]+$/.test(path)) return null;
  return `https://github.com${path}`;
}

/** Returns the validated GitHub App installation URL, or `undefined` if `htmlUrl` fails origin validation. */
export function githubAppInstallUrl(htmlUrl: string): string | undefined {
  const safe = validGitHubAppUrl(htmlUrl);
  return safe ? `${safe}/installations/new` : undefined;
}

/** Exchanges GitHub's code for the App ID and private key. The server keeps neither. */
export async function convertManifest(scope: RepositoryScope, code: string, signal: AbortSignal): Promise<CreatedApp> {
  const payload = await connectorRequest(`${MANIFEST_PATH}/conversions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: scope.workspaceId, memberId: scope.memberId, code }),
    signal,
  });
  const htmlUrl = isRecord(payload) && isNonEmptyString(payload.htmlUrl) ? validGitHubAppUrl(payload.htmlUrl) : null;
  if (!isRecord(payload) || !isNonEmptyString(payload.appId) || !isNonEmptyString(payload.slug) || !isNonEmptyString(payload.name)
    || htmlUrl === null || !isNonEmptyString(payload.privateKey)
    || (payload.owner !== null && !isNonEmptyString(payload.owner))) {
    throw new Error("Invalid created GitHub App");
  }
  return {
    appId: payload.appId,
    slug: payload.slug,
    name: payload.name,
    htmlUrl,
    owner: payload.owner,
    privateKey: payload.privateKey,
  };
}
