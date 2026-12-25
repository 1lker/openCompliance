import { i18n } from "../i18n";
import { dateLabel, formatInlineCount, translate } from "../i18n/securityOperations";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { components } from "../generated/schema";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isRecord, isStringArray } from "../shared/decoders";
import type { PersonRecord } from "../ui/Person";
import { MAX_COUNT } from "./CountSettingField";

type Schemas = components["schemas"];

/** The type of a test's parameter. */
export type ParameterKind = Schemas["TestParameterKind"];

/** The semantic input control a client renders for a parameter. */
export type ParameterControl = Schemas["TestParameterControl"];

/** Inclusive provider-documented numeric bounds for a numeric parameter. */
export type ParameterBounds = Schemas["TestParameterBounds"];

export type ParameterValue = Schemas["TestParameterValue"];

/**
 * Where a parameter's value comes from: not set, "none" (an empty list the operator confirmed),
 * the operator's value, or a default a published source states for that exact parameter.
 */
export type SettingState = Schemas["TestSettingState"];

/** One parameter of a test, with its state, its default and who set it. */
export type TestSetting = Schemas["TestSettingView"];

/** What a change asks for: a value, none for a list, or back to the default (or not set). */
export type SettingChange = Schemas["TestSettingChange"];

/** Structured HTTP 400 refusal naming the parameter and server-provided validation detail. */
export type InvalidTestSettingError = {
  parameter: string;
  detail: string;
};

/** The most a whole-number parameter holds (days, or the bounds of a count): the API stores each as a 16-bit whole number. */
export const MAX_WHOLE_NUMBER = 65535;

/** Largest whole number of hours the API's 32-bit unsigned parser accepts (`u32::MAX`). */
export const MAX_HOURS = 0xffffffff;

const kinds: ReadonlySet<string> = new Set(["days", "count", "names", "range", "label"]);

const controlKind: ReadonlyMap<string, ParameterKind> = new Map([
  ["days", "days"],
  ["count", "count"],
  ["hours", "label"],
  ["boolean", "label"],
  ["choice", "label"],
  ["multi_choice", "names"],
  ["support_date_overrides", "names"],
  ["names", "names"],
  ["range", "range"],
  ["label", "label"],
]);

const ISO_CALENDAR_DATE = /^\d{4}-\d{2}-\d{2}$/;

const wholeNumber = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= MAX_WHOLE_NUMBER;

const countNumber = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= MAX_COUNT;

/** Whether `value` is a real Gregorian calendar date in `YYYY-MM-DD` form. */
export function isIsoCalendarDate(value: string): boolean {
  if (!ISO_CALENDAR_DATE.test(value) || value.startsWith("0000")) return false;
  const parsed = new Date(`${value}T00:00:00Z`);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().startsWith(`${value}T`);
}

/** Splits one `<identifier>=<YYYY-MM-DD>` support-date override entry into its identifier and ISO date. */
export function parseSupportDateOverride(entry: string): { identifier: string; date: string } | null {
  const separator = entry.indexOf("=");
  if (separator <= 0) return null;
  const identifier = entry.slice(0, separator).trim();
  const date = entry.slice(separator + 1).trim();
  if (!identifier || !isIsoCalendarDate(date)) return null;
  return { identifier, date };
}

/** Matches a stored option value to its API-declared canonical spelling (case-insensitive). */
export function canonicalOption(raw: string, options?: readonly string[]): string {
  if (!options || options.length === 0) return raw;
  const lower = raw.toLowerCase();
  return options.find((option) => option.toLowerCase() === lower) ?? raw;
}

export function decodeValue(value: unknown): ParameterValue {
  if (!isRecord(value)) throw new Error("Invalid test setting");
  if (value.kind === "days" && wholeNumber(value.days)) return { kind: "days", days: value.days };
  if (value.kind === "count" && countNumber(value.count)) return { kind: "count", count: value.count };
  if (value.kind === "names" && isStringArray(value.names)) {
    return { kind: "names", names: value.names };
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

function boundsCeiling(control: ParameterControl): number | null {
  switch (control) {
    case "days":
    case "range":
      return MAX_WHOLE_NUMBER;
    case "count":
      return MAX_COUNT;
    case "hours":
      return MAX_HOURS;
    default:
      return null;
  }
}

function decodeBounds(value: unknown, control: ParameterControl): ParameterBounds | undefined {
  if (value === undefined || value === null) return undefined;
  const ceiling = boundsCeiling(control);
  if (
    !isRecord(value)
    || !isNonNegativeSafeInteger(value.min)
    || (ceiling !== null && value.min > ceiling)
  ) {
    throw new Error("Invalid test setting");
  }
  if (value.max !== undefined && value.max !== null) {
    if (
      typeof value.max !== "number"
      || !Number.isSafeInteger(value.max)
      || value.max < value.min
      || (ceiling !== null && value.max > ceiling)
    ) {
      throw new Error("Invalid test setting");
    }
    return { min: value.min, max: value.max };
  }
  return { min: value.min };
}

function decodeOptions(value: unknown, control: ParameterControl): string[] | undefined {
  const required = control === "choice" || control === "multi_choice";
  if (value === undefined) {
    if (required) throw new Error("Invalid test setting");
    return undefined;
  }
  if (!Array.isArray(value) || !value.every(isNonBlankString)) {
    throw new Error("Invalid test setting");
  }
  if (required && value.length === 0) throw new Error("Invalid test setting");
  return value.length > 0 ? (value as string[]) : undefined;
}

export function decodeSettings(value: unknown): TestSetting[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new Error("Invalid test settings");
  return value.map((setting: unknown) => {
    if (!isRecord(setting) || typeof setting.key !== "string" || typeof setting.label !== "string"
      || typeof setting.description !== "string" || typeof setting.kind !== "string" || !kinds.has(setting.kind)
      || typeof setting.control !== "string" || controlKind.get(setting.control) !== setting.kind
      || typeof setting.nameHint !== "string") throw new Error("Invalid test setting");
    const control = setting.control as ParameterControl;
    const bounds = decodeBounds(setting.bounds, control);
    const options = decodeOptions(setting.options, control);
    const fallback = setting.default;
    if (fallback !== null && !(isRecord(fallback) && typeof fallback.source === "string" && typeof fallback.version === "string")) {
      throw new Error("Invalid test setting");
    }
    return {
      key: setting.key,
      label: setting.label,
      description: setting.description,
      kind: setting.kind as ParameterKind,
      control,
      ...(bounds !== undefined ? { bounds } : {}),
      ...(options !== undefined ? { options } : {}),
      nameHint: setting.nameHint,
      current: decodeState(setting.current),
      default: fallback === null ? null : { value: decodeValue(fallback.value), source: fallback.source as string, version: fallback.version as string },
      setBy: decodePerson(setting.setBy),
      setAt: typeof setting.setAt === "string" ? setting.setAt : null,
    };
  });
}

/**
 * A setting's name within a sentence ("Change …"). English lowers a plain capitalized first word and keeps acronyms
 * (`OS`, `SSM`, `S3`, `KMS`) and product names. Other languages keep the name as it is: it can open the sentence there.
 */
export function labelInPhrase(label: string): string {
  if (i18n.language !== "en") return label;
  return label.replace(/^([A-Z])([a-z-]+(?:\s|$))/, (_, first: string, rest: string) => `${first.toLowerCase()}${rest}`);
}

/** A value as the page and a record show it. */
export function valueText(value: ParameterValue): string {
  switch (value.kind) {
    case "days": return translate("tests.dayCount", { count: value.days, number: formatInlineCount(value.days) });
    case "count": return formatInlineCount(value.count);
    case "names": return value.names.length === 0 ? translate("tests.none") : value.names.join(", ");
    case "range": return translate("tests.range", { min: formatInlineCount(value.min), max: formatInlineCount(value.max) });
    case "label": return value.label;
  }
}

function formatSettingValue(
  value: ParameterValue,
  setting?: Pick<TestSetting, "control" | "options">,
): string {
  if (!setting) return valueText(value);
  switch (setting.control) {
    case "hours":
      if (value.kind === "label") {
        const label = value.label.trim();
        const hours = Number(label);
        return translate("tests.hourCount", {
          count: hours,
          number: String(hours) === label && Number.isSafeInteger(hours) ? formatInlineCount(hours) : label,
        });
      }
      return valueText(value);
    case "boolean":
      if (value.kind === "label") {
        const lower = value.label.trim().toLowerCase();
        if (lower === "true") return translate("tests.trueValue");
        if (lower === "false") return translate("tests.falseValue");
        return value.label;
      }
      return valueText(value);
    case "choice":
      if (value.kind === "label") {
        return canonicalOption(value.label.trim(), setting.options);
      }
      return valueText(value);
    case "multi_choice":
      if (value.kind === "names") {
        return value.names.length === 0
          ? translate("tests.none")
          : value.names.map((name) => canonicalOption(name.trim(), setting.options)).join(", ");
      }
      return valueText(value);
    case "support_date_overrides":
      if (value.kind === "names") {
        if (value.names.length === 0) return translate("tests.none");
        return value.names.map((entry) => {
          const parsed = parseSupportDateOverride(entry);
          return parsed ? translate("tests.overrideDate", { identifier: parsed.identifier, date: dateLabel(parsed.date) }) : entry;
        }).join(", ");
      }
      return valueText(value);
    case "days":
    case "count":
    case "range":
    case "names":
    case "label":
      return valueText(value);
  }
}

/** A state as one short phrase: the value, or what stands in for it. */
export function stateValueText(
  state: SettingState,
  setting?: Pick<TestSetting, "control" | "options">,
): string {
  switch (state.state) {
    case "unset": return translate("tests.unset");
    case "none": return translate("tests.none");
    case "operator":
    case "default": return formatSettingValue(state.value, setting);
  }
}

/** Where the value comes from, as the page shows it beside the value. */
export function originText(state: SettingState): string {
  switch (state.state) {
    case "unset": return translate("tests.noDefault");
    case "none": return translate("tests.byOperatorOrigin");
    case "operator": return translate("tests.byOperatorOrigin");
    case "default": return translate("tests.defaultValue", { source: state.source, version: state.version });
  }
}

/**
 * Extracts a structured HTTP 400 `invalid_test_setting` refusal naming the parameter and its
 * server-provided validation detail; returns null for generic 400s or other errors.
 */
export function invalidSettingError(error: unknown): InvalidTestSettingError | null {
  if (!(error instanceof ApiError) || error.status !== 400 || !isRecord(error.payload)) {
    return null;
  }
  const { error: code, parameter, detail } = error.payload;
  if (
    code !== "invalid_test_setting"
    || !isNonBlankString(parameter)
    || !isNonBlankString(detail)
  ) {
    return null;
  }
  return { parameter, detail };
}

/** Translate the validation envelope without discarding an unfamiliar server detail or a parameter-specific hint. */
export function settingErrorText(detail: string): string {
  const match = /^Invalid value for (.+) \(([^)]+)\): expected (.+)\.$/.exec(detail);
  if (!match) return detail;
  const [, label, parameter, expected] = match;
  const key = ["days", "count", "names", "range", "label"].find(
    (kind) => translate(`tests.expected.${kind}`, { lng: "en" }) === expected,
  );
  return translate("tests.invalidSetting", {
    label, parameter, expected: key ? translate(`tests.expected.${key}`) : expected,
  });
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
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  if (!isRecord(payload) || payload.ruleId !== ruleId) throw new ControlScopeError();
  return decodeSettings(payload.settings);
}
