import { isRecord, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import type { PersonRecord } from "../ui/Person";

/** The type of a test's parameter. */
export type ParameterKind = "days" | "names" | "range" | "label";

export type ParameterValue =
  | { kind: "days"; days: number }
  | { kind: "names"; names: string[] }
  | { kind: "range"; min: number; max: number }
  | { kind: "label"; label: string };

/**
 * Where a parameter's value comes from: not set, "none" (an empty list the operator confirmed),
 * the operator's value, or a default a published source states for that exact parameter.
 */
export type SettingState =
  | { state: "unset" }
  | { state: "none" }
  | { state: "operator"; value: ParameterValue }
  | { state: "default"; value: ParameterValue; source: string; version: string };

export type TestSetting = {
  key: string;
  label: string;
  description: string;
  kind: ParameterKind;
  /** What one name of a list is, such as "Google Directory user ID". */
  nameHint: string;
  current: SettingState;
  default: { value: ParameterValue; source: string; version: string } | null;
  setBy: PersonRecord | null;
  setAt: string | null;
};

/** What a change asks for: a value, none for a list, or back to the default (or not set). */
export type SettingChange =
  | { state: "operator"; value: ParameterValue }
  | { state: "none" }
  | { state: "cleared" };

/** The most a whole-number parameter holds (days, or the bounds of a count): the API stores each as a 16-bit whole number. */
export const MAX_WHOLE_NUMBER = 65535;

const kinds: ReadonlySet<string> = new Set(["days", "names", "range", "label"]);

const wholeNumber = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= MAX_WHOLE_NUMBER;

export function decodeValue(value: unknown): ParameterValue {
  if (!isRecord(value)) throw new Error("Invalid test setting");
  if (value.kind === "days" && wholeNumber(value.days)) return { kind: "days", days: value.days };
  if (value.kind === "names" && Array.isArray(value.names) && value.names.every((name) => typeof name === "string")) {
    return { kind: "names", names: value.names as string[] };
  }
  if (value.kind === "range" && wholeNumber(value.min) && wholeNumber(value.max)) {
    return { kind: "range", min: value.min, max: value.max };
  }
  if (value.kind === "label" && typeof value.label === "string") return { kind: "label", label: value.label };
  throw new Error("Invalid test setting");
}

export function decodeState(value: unknown): SettingState {
  if (!isRecord(value)) throw new Error("Invalid test setting");
  switch (value.state) {
    case "unset": return { state: "unset" };
    case "none": return { state: "none" };
    case "operator": return { state: "operator", value: decodeValue(value.value) };
    case "default":
      if (typeof value.source !== "string" || typeof value.version !== "string") throw new Error("Invalid test setting");
      return { state: "default", value: decodeValue(value.value), source: value.source, version: value.version };
    default: throw new Error("Invalid test setting");
  }
}

function decodePerson(value: unknown): PersonRecord | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.displayName !== "string") {
    throw new Error("Invalid test setting");
  }
  return { id: value.id, displayName: value.displayName, ...(typeof value.active === "boolean" ? { active: value.active } : {}) };
}

export function decodeSettings(value: unknown): TestSetting[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new Error("Invalid test settings");
  return value.map((setting: unknown) => {
    if (!isRecord(setting) || typeof setting.key !== "string" || typeof setting.label !== "string"
      || typeof setting.description !== "string" || typeof setting.kind !== "string" || !kinds.has(setting.kind)
      || typeof setting.nameHint !== "string") throw new Error("Invalid test setting");
    const fallback = setting.default;
    if (fallback !== null && !(isRecord(fallback) && typeof fallback.source === "string" && typeof fallback.version === "string")) {
      throw new Error("Invalid test setting");
    }
    return {
      key: setting.key,
      label: setting.label,
      description: setting.description,
      kind: setting.kind as ParameterKind,
      nameHint: setting.nameHint,
      current: decodeState(setting.current),
      default: fallback === null ? null : { value: decodeValue(fallback.value), source: fallback.source as string, version: fallback.version as string },
      setBy: decodePerson(setting.setBy),
      setAt: typeof setting.setAt === "string" ? setting.setAt : null,
    };
  });
}

/** A value as the page and a record show it. */
export function valueText(value: ParameterValue): string {
  switch (value.kind) {
    case "days": return value.days === 1 ? "1 day" : `${value.days} days`;
    case "names": return value.names.length === 0 ? "None" : value.names.join(", ");
    case "range": return `${value.min} to ${value.max}`;
    case "label": return value.label;
  }
}

/** A state as one short phrase: the value, or what stands in for it. */
export function stateValueText(state: SettingState): string {
  switch (state.state) {
    case "unset": return "Not set";
    case "none": return "None";
    case "operator":
    case "default": return valueText(state.value);
  }
}

/** Where the value comes from, as the page shows it beside the value. */
export function originText(state: SettingState): string {
  switch (state.state) {
    case "unset": return "No default: a published source states no value for this setting";
    case "none": return "Set by operator";
    case "operator": return "Set by operator";
    case "default": return `Default (${state.source}, ${state.version})`;
  }
}

/** Changes one setting of a test and returns the test's settings after it. */
export async function changeSetting(
  access: WorkspaceAccess,
  ruleId: string,
  key: string,
  change: SettingChange,
  signal?: AbortSignal,
): Promise<TestSetting[]> {
  if (access.role !== "operator") throw new ControlScopeError();
  const response = await fetch(
    `/api/test-catalog/${encodeURIComponent(ruleId)}/settings/${encodeURIComponent(key)}`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(change),
      signal,
      cache: "no-store",
    },
  );
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ControlApiError(response.status, isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined);
  }
  if (!isRecord(payload) || payload.ruleId !== ruleId) throw new ControlScopeError();
  return decodeSettings(payload.settings);
}
