import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { ApiError } from "../shared/apiError";
import { isPositiveSafeInteger, isRecord, isStringArray, isTimestamp } from "../shared/decoders";

const endpoint = "/api/cookie-banner";
type Route = paths[typeof endpoint];
type Dashboard = Route["get"]["responses"][200]["content"]["application/json"];
type Publish = Route["put"]["requestBody"]["content"]["application/json"];
export type BannerSettings = components["schemas"]["BannerSettings"];
export type BannerDraft = Pick<Publish, "version" | "settings">;

function isNotice(value: unknown): value is components["schemas"]["CookieNotice"] {
  if (!isRecord(value) || !isPositiveSafeInteger(value.version) || typeof value.site_key !== "string") return false;
  const settings = value.settings;
  return isRecord(settings) && typeof settings.origin === "string" && isStringArray(settings.categories)
    && Array.isArray(settings.texts) && settings.texts.every(text => isRecord(text)
      && typeof text.language === "string" && typeof text.title === "string" && typeof text.message === "string");
}

function isDashboard(value: Record<string, unknown>): value is Dashboard {
  // requestControlPayload already checked access against this session.
  return (value.notice === null || isNotice(value.notice))
    && Array.isArray(value.decisions) && value.decisions.every(row => isRecord(row)
      && isPositiveSafeInteger(row.version) && typeof row.visitor === "string"
      && typeof row.language === "string" && isStringArray(row.accepted) && isTimestamp(row.recorded_at))
    && Array.isArray(value.observations) && value.observations.every(row => isRecord(row)
      && typeof row.name === "string" && isTimestamp(row.seen_at));
}

async function requestDashboard(access: WorkspaceAccess, options: RequestInit): Promise<Dashboard> {
  const payload = await requestControlPayload(endpoint, access, options);
  if (!isDashboard(payload)) throw new ApiError(500, "invalid_cookie_dashboard");
  return payload;
}

export function loadCookieDashboard(access: WorkspaceAccess, signal: AbortSignal) {
  return requestDashboard(access, { signal });
}

export function publishCookieBanner(access: WorkspaceAccess, draft: BannerDraft) {
  const body: Publish = { ...draft, workspaceId: access.workspaceId, memberId: access.memberId };
  return requestDashboard(access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}
