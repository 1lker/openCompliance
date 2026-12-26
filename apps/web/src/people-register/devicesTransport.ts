import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { components } from "../generated/schema";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";
import { decodeOwnComputer, type OwnComputer } from "./computerStatements";

type Schemas = components["schemas"];
export type PostureDevice = Schemas["PostureDevice"];
export type DeviceStanding = Schemas["DeviceStanding"];
/** Which devices the register lists: the `standing` query parameter of `GET /api/program/devices`. */
export type DeviceFilter = "all" | "attention" | "partly_reported" | "not_reported" | "meets" | "unassigned";
export type DeviceSource = Schemas["DeviceSource"];
export type DeviceSummary = Schemas["DeviceSummary"];

export type DevicesQuery = { q: string; standing: DeviceFilter; person: string | null; page: number };
export type DevicesPage = {
  devices: PostureDevice[];
  sources: DeviceSource[];
  summary: DeviceSummary;
  total: number;
  page: number;
  pageSize: number;
};
export type MyDevices = { devices: PostureDevice[]; ownComputer: OwnComputer | null };

const STANDINGS = ["meets", "attention", "partly_reported", "not_reported"] as const satisfies readonly DeviceStanding[];
export type DeviceSetting = Schemas["DeviceSetting"];
const SETTINGS = ["screen_lock", "firewall", "antivirus"] as const satisfies readonly DeviceSetting[];
type Platform = Schemas["DeviceRosterPlatform"];
const PLATFORMS = ["macos", "windows", "linux", "ios", "ipados", "android", "chromeos", "other"] as const satisfies readonly Platform[];

function isNullableText(value: unknown): boolean {
  return value === null || typeof value === "string";
}

function isNullableFlag(value: unknown): boolean {
  return value === null || typeof value === "boolean";
}

function isSettings(value: unknown): value is DeviceSetting[] {
  return Array.isArray(value) && value.every((setting) => isOneOf(SETTINGS, setting));
}

function isOwner(value: unknown): boolean {
  return value === null || (isRecord(value) && typeof value.id === "string" && /^[1-9][0-9]{0,18}$/.test(value.id)
    && isNonBlankString(value.displayName) && isNullableText(value.email));
}

function isDevice(value: unknown): value is PostureDevice {
  return isRecord(value) && isNonBlankString(value.provider) && isNonBlankString(value.source)
    && isNonBlankString(value.deviceId) && isNullableText(value.name) && isNullableText(value.serialNumber)
    && isOneOf(PLATFORMS, value.platform) && isNullableText(value.osVersion)
    && (value.lastSeenAt === null || isTimestamp(value.lastSeenAt)) && isOwner(value.owner)
    && typeof value.userNamed === "boolean" && isNullableFlag(value.diskEncrypted)
    && isNullableFlag(value.screenLock) && isNullableFlag(value.firewall) && isNullableFlag(value.antivirus)
    && isSettings(value.outdated) && isSettings(value.needsSetup) && isSettings(value.leftOut) && isSettings(value.reportable)
    && isOneOf(STANDINGS, value.standing) && typeof value.sourceComplete === "boolean";
}

function isSource(value: unknown): value is DeviceSource {
  return isRecord(value) && isNonBlankString(value.provider) && isNonBlankString(value.label)
    && isTimestamp(value.asOf) && typeof value.complete === "boolean";
}

function isSummary(value: unknown): value is DeviceSummary {
  return isRecord(value) && ["total", "meets", "attention", "partlyReported", "notReported", "unassigned"]
    .every((key) => isNonNegativeSafeInteger(value[key]));
}

async function send(path: string, access: WorkspaceAccess, signal: AbortSignal): Promise<Record<string, unknown>> {
  const response = await fetch(path, { signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  return payload;
}

/** One page of the workspace's managed devices, by person, with what their device manager reports. */
export async function listDevices(access: WorkspaceAccess, query: DevicesQuery, signal: AbortSignal): Promise<DevicesPage> {
  if (access.role !== "operator") throw new ControlScopeError();
  const params = new URLSearchParams();
  if (query.q.trim()) params.set("q", query.q.trim());
  if (query.standing !== "all") params.set("standing", query.standing);
  if (query.person) params.set("person", query.person);
  if (query.page > 1) params.set("page", String(query.page));
  const suffix = params.toString() ? `?${params}` : "";
  const { devices, sources, summary, total, page, pageSize } = await send(`/api/program/devices${suffix}`, access, signal);
  if (!Array.isArray(devices) || !devices.every(isDevice) || !Array.isArray(sources) || !sources.every(isSource)
    || !isSummary(summary) || !isNonNegativeSafeInteger(total) || !isNonNegativeSafeInteger(page)
    || !isNonNegativeSafeInteger(pageSize)) {
    throw new Error("Invalid devices page");
  }
  return { devices, sources, summary, total, page, pageSize };
}

/** The managed devices assigned to the signed-in member's work email, and what they state about their own computer. */
export async function listMyDevices(access: WorkspaceAccess, signal: AbortSignal): Promise<MyDevices> {
  const { devices, ownComputer } = await send("/api/devices/mine", access, signal);
  if (!Array.isArray(devices) || !devices.every(isDevice)) {
    throw new Error("Invalid devices");
  }
  return { devices, ownComputer: decodeOwnComputer(ownComputer) };
}

/** A device's key in the URL and in lists: its device manager and that manager's own ID. */
export function deviceKey(device: Pick<PostureDevice, "provider" | "deviceId">): string {
  return `${device.provider}:${device.deviceId}`;
}
