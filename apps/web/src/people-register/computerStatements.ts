import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";
import { body, operatorOnly, send } from "./transport";

type Schemas = components["schemas"];
export type ComputerStatement = Schemas["ComputerStatement"];
export type OwnComputer = Schemas["OwnComputer"];
export type PersonStatement = Schemas["PersonStatement"];
export type StatedPlatform = Schemas["StatedPlatform"];
export type StatedAnswer = Schemas["StatedSetting"];
/** The settings somebody answers for, by their field of a statement. */
export type StatedSettingName = "diskEncryption" | "screenLock" | "updates" | "malwareProtection";
export type StatementInput = Pick<ComputerStatement, "platform" | StatedSettingName>;

export type StatementsPage = {
  asking: boolean;
  people: PersonStatement[];
  withoutAccount: number;
  total: number;
  page: number;
  pageSize: number;
};

export const STATED_PLATFORMS = ["macos", "windows", "linux", "chromeos", "other"] as const satisfies readonly StatedPlatform[];
export const STATED_ANSWERS = ["yes", "no", "unsure"] as const satisfies readonly StatedAnswer[];
export const STATED_SETTINGS = ["diskEncryption", "screenLock", "updates", "malwareProtection"] as const satisfies readonly StatedSettingName[];

const DATE = /^\d{4}-\d{2}-\d{2}$/;

function isStatement(value: unknown): value is ComputerStatement {
  return isRecord(value) && isOneOf(STATED_PLATFORMS, value.platform)
    && STATED_SETTINGS.every((setting) => isOneOf(STATED_ANSWERS, value[setting]))
    && isTimestamp(value.statedAt) && typeof value.renewOn === "string" && DATE.test(value.renewOn)
    && typeof value.current === "boolean";
}

function isPersonStatement(value: unknown): value is PersonStatement {
  return isRecord(value) && isRecord(value.person) && typeof value.person.id === "string"
    && isNonBlankString(value.person.displayName) && typeof value.asked === "boolean" && typeof value.overdue === "boolean"
    && (value.dueOn === null || (typeof value.dueOn === "string" && DATE.test(value.dueOn)))
    && (value.statement === null || isStatement(value.statement))
    && (value.earlier === null || (Array.isArray(value.earlier) && value.earlier.every(isStatement)));
}

export function decodeOwnComputer(value: unknown): OwnComputer | null {
  if (value === null) return null;
  if (!isRecord(value) || typeof value.asked !== "boolean" || !(value.statement === null || isStatement(value.statement))
    || !Array.isArray(value.earlier) || !value.earlier.every(isStatement)) {
    throw new Error("Invalid computer statement");
  }
  return { asked: value.asked, statement: value.statement, earlier: value.earlier };
}

/** What people stated about their own computers, those with something to follow up first; `person` narrows it to one. */
export async function listStatements(access: WorkspaceAccess, query: { person: string | null; page: number },
  signal: AbortSignal): Promise<StatementsPage> {
  operatorOnly(access);
  const params = new URLSearchParams();
  if (query.person) params.set("person", query.person);
  if (query.page > 1) params.set("page", String(query.page));
  const suffix = params.toString() ? `?${params}` : "";
  const { asking, people, withoutAccount, total, page, pageSize } = await send(`/api/program/device-statements${suffix}`,
    access, { signal, cache: "no-store" });
  if (typeof asking !== "boolean" || !Array.isArray(people) || !people.every(isPersonStatement)
    || !isNonNegativeSafeInteger(withoutAccount) || !isNonNegativeSafeInteger(total) || !isNonNegativeSafeInteger(page)
    || !isNonNegativeSafeInteger(pageSize)) {
    throw new Error("Invalid computer statements");
  }
  return { asking, people, withoutAccount, total, page, pageSize };
}

/** Starts or stops asking people without a managed computer to state their settings. */
export async function askForStatements(access: WorkspaceAccess, asking: boolean, signal: AbortSignal): Promise<void> {
  operatorOnly(access);
  await send("/api/program/device-statements/asking", access, body(access, "PUT", { asking }, signal));
}

/** Records the signed-in member's own word on their computer; what they stated before becomes an earlier answer. */
export async function stateOwnComputer(access: WorkspaceAccess, input: StatementInput, signal: AbortSignal): Promise<void> {
  await send("/api/devices/mine/statement", access, body(access, "PUT", input, signal));
}
