import { workspaceHref } from "../routes/paths";
import { isNonEmptyString, isRecord } from "../shared/decoders";
import { leaveSite } from "../ui/overlay/useHoldBack";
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
    // After the App is installed GitHub returns here with the installation's ID, so nobody looks it up.
    setup_url: `${origin}${RETURN_VIEW}`,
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
  leaveSite(() => form.submit());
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

/** Where the created App is installed, kept in this browser until its installation is saved. Not a secret. */
const INSTALL_KEY = "open-compliance.github-app-install-url";

export function rememberInstallUrl(htmlUrl: string): void {
  localStorage.setItem(INSTALL_KEY, githubAppInstallUrl(htmlUrl));
}

export function rememberedInstallUrl(): string | null {
  const raw = localStorage.getItem(INSTALL_KEY);
  const app = raw?.endsWith("/installations/new") ? validGitHubAppUrl(raw.slice(0, -"/installations/new".length)) : null;
  return app ? githubAppInstallUrl(app) : null;
}

export function forgetInstallUrl(): void {
  localStorage.removeItem(INSTALL_KEY);
}

/**
 * Whether GitHub came back to this screen after the App was installed, and the search without GitHub's
 * parameters. The installation ID in the address is not used: anyone can write such an address, so the server
 * asks GitHub where the App is installed.
 */
export function installReturn(search: string): { returned: boolean; rest: string } {
  const params = new URLSearchParams(search);
  if (!params.has("installation_id") && !params.has("setup_action")) return { returned: false, rest: search };
  params.delete("installation_id");
  params.delete("setup_action");
  return { returned: true, rest: `?${params.toString()}` };
}

export type AppInstallations = {
  appSaved: boolean;
  /** Where the App is installed from, when GitHub gave the App's page. */
  installUrl: string | null;
  installations: { id: string; account: string | null }[];
};

/** Where the saved App is installed, read by the server from GitHub as the App. */
export async function findInstallations(scope: RepositoryScope, signal: AbortSignal): Promise<AppInstallations> {
  const payload = await connectorRequest("/api/connectors/github/app-installations", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: scope.workspaceId, memberId: scope.memberId }),
    signal,
  });
  if (!isRecord(payload) || typeof payload.appSaved !== "boolean" || !Array.isArray(payload.installations)
    || (payload.appUrl !== null && typeof payload.appUrl !== "string")) {
    throw new Error("Invalid GitHub App installations");
  }
  const installations = payload.installations.map((entry: unknown) => {
    if (!isRecord(entry) || typeof entry.id !== "string" || !/^[1-9][0-9]{0,19}$/.test(entry.id)
      || (entry.account !== null && !isNonEmptyString(entry.account))) {
      throw new Error("Invalid GitHub App installation");
    }
    return { id: entry.id, account: entry.account };
  });
  const app = payload.appUrl === null ? null : validGitHubAppUrl(payload.appUrl, true);
  return { appSaved: payload.appSaved, installUrl: app ? githubAppInstallUrl(app) : null, installations };
}

/**
 * A GitHub App page's address without a trailing slash: `/apps/<slug>`, on github.com unless `onAnyGitHub`. The
 * server has checked an App's page against the GitHub it is connected to, whose own server uses `/github-apps/<slug>`.
 */
export function validGitHubAppUrl(raw: string, onAnyGitHub = false): string | null {
  if (raw.includes("..")) return null;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (
    (onAnyGitHub ? parsed.protocol !== "https:" : parsed.origin !== "https://github.com")
    || parsed.username !== ""
    || parsed.password !== ""
    || parsed.search !== ""
    || parsed.hash !== ""
  ) {
    return null;
  }
  const path = parsed.pathname.endsWith("/") ? parsed.pathname.slice(0, -1) : parsed.pathname;
  if (!(onAnyGitHub ? /^\/(?:github-)?apps\/[A-Za-z0-9_-]+$/ : /^\/apps\/[A-Za-z0-9_-]+$/).test(path)) return null;
  return `${parsed.origin}${path}`;
}

/** The installation URL of a created App. `htmlUrl` is the one `convertManifest` already checked and normalized. */
export function githubAppInstallUrl(htmlUrl: string): string {
  return `${htmlUrl}/installations/new`;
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
