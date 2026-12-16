import { translate } from "../i18n/incidents-actions-registers";
import { queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { isPersonOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { isNonEmptyString, isOneOf, isPositiveSafeInteger, isRecord, isTimestamp, isValidId, isValidText } from "../shared/decoders";
import { LINKED_ITEMS_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import type { PersonRecord } from "../ui/Person";
import type { NamedControl } from "../ui/pickers/ControlPicker";
import { iso27001IsmsKeys } from "./queries";
import { approvalKey } from "./registerApprovalApi";
import { Iso27001ScopeError, requestScopedJson } from "./transport";

export const registers = {
  context: {
    get label() { return translate("contextIssues41"); },
    get noun() { return translate("issue"); },
    get plural() { return translate("issues"); },
    get title() { return translate("internalOrExternalIssue"); },
    get details() { return translate("howItAffectsTheBusiness"); },
    get response() { return translate("howWePlanToRespond"); },
  },
  parties: {
    get label() { return translate("interestedParties42"); },
    get noun() { return translate("party"); },
    get plural() { return translate("parties"); },
    get title() { return translate("personOrGroup"); },
    get details() { return translate("whatTheyRequire"); },
    get response() { return translate("commitmentsWeWillMeetAndHow"); },
  },
  roles: {
    get label() { return translate("rolesAndCompetence53And7"); },
    get noun() { return translate("role"); },
    get plural() { return translate("roles"); },
    get title() { return translate("roleTitle"); },
    get details() { return translate("responsibilitiesAndDecisionAuthority"); },
    get response() { return translate("skillsNeededAndHowWeVerifyThem"); },
  },
  metrics: {
    get label() { return translate("measurementMetrics91"); },
    get noun() { return translate("metric"); },
    get plural() { return translate("metrics"); },
    get title() { return translate("metricTitle"); },
    get details() { return translate("dataSourceCalculationAndFrequency"); },
    get response() { return translate("targetAndHowResultsAreEvaluated"); },
  },
  software: {
    get label() { return translate("approvedSoftwareAnnexA595"); },
    get noun() { return translate("software"); },
    get plural() { return translate("software"); },
    get title() { return translate("softwareOrService"); },
    get details() { return translate("whatItIsUsedFor"); },
    get response() { return translate("approvalConditionsAndTheDataItHolds"); },
  },
  continuity: {
    get label() { return translate("continuityDependenciesAnnexA529And"); },
    get noun() { return translate("dependency"); },
    get plural() { return translate("dependencies"); },
    get title() { return translate("dependencyTitle"); },
    get details() { return translate("whatStopsWhenItIsUnavailable"); },
    get response() { return translate("fallbackAndRecoveryTarget"); },
  },
};
export type Kind = keyof typeof registers;
export const kinds = Object.keys(registers) as Kind[];
export const statuses = ["draft", "active", "retired"] as const;
export type Status = typeof statuses[number];
export const statusOptions = statuses.map(value => ({ value, get label() { return translate(value === "retired" ? "retiredStatus" : value); } }));

export type Revision = {
  kind: Kind;
  id: string;
  revision: number;
  title: string;
  details: string;
  response: string;
  owner: PersonRecord;
  reviewOn: string;
  overdue: boolean;
  status: Status;
  controls: NamedControl[];
  reviewNote: string | null;
  /** The suggestion the record was created from: `profile:<answer>` or `vendor:<id>`. */
  source: string | null;
  actor: PersonRecord;
  recordedAt: string;
}

function person(value: unknown): value is PersonRecord {
  return isRecord(value) && isValidId(value.id) && isPersonOf(value, value.id);
}

function validRevision(value: unknown, kind: Kind): value is Revision {
  return isRecord(value) && value.kind === kind && isProgramRecordId(value.id)
    && isPositiveSafeInteger(value.revision) && isValidText(value.title, TITLE_MAX)
    && isValidText(value.details, TEXT_MAX) && isValidText(value.response, TEXT_MAX)
    && person(value.owner) && person(value.actor) && isTimestamp(value.recordedAt)
    && typeof value.overdue === "boolean" && isControlDate(value.reviewOn) && isOneOf(statuses, value.status)
    && (value.reviewNote === null || isValidText(value.reviewNote, TEXT_MAX))
    && (value.source === null || isSource(value.source))
    && Array.isArray(value.controls) && value.controls.length <= LINKED_ITEMS_MAX
    && value.controls.every(c => isRecord(c) && isProgramRecordId(c.id) && isNonEmptyString(c.title));
}

const SOURCE = /^(profile:[a-z][a-z0-9_]{0,40}(:[a-z][a-z0-9_]{0,40})?|vendor:[1-9][0-9]{0,18})$/;

function isSource(value: unknown): value is string {
  return typeof value === "string" && SOURCE.test(value);
}

const path = "/api/iso-27001/registers";

function registerKey(access: WorkspaceAccess, kind: Kind, history?: string) {
  return [...iso27001IsmsKeys.all(access), "registers", kind, history ?? "list"] as const;
}

export function refreshRegister(client: QueryClient, access: WorkspaceAccess, kind: Kind, id: string) {
  // A changed review date or status can move a row between pages and filtered lists.
  void client.invalidateQueries({ queryKey: iso27001IsmsKeys.readinessRoot(access) });
  void client.invalidateQueries({ queryKey: registerKey(access, kind) });
  void client.invalidateQueries({ queryKey: approvalKey(access, kind) });
  client.removeQueries({ queryKey: registerKey(access, kind, id), type: "inactive" });
}

export function registerPage(access: WorkspaceAccess, kind: Kind, page: number, filters: { history?: string; q?: string; status?: Status }) {
  const params = new URLSearchParams({ kind, page: String(page), ...filters });
  return queryOptions({
    queryKey: [...registerKey(access, kind, filters.history), params.toString()],
    queryFn: async ({ signal }) => {
      const { record } = await requestScopedJson(path + "?" + params, access, {}, signal);
      if (!Array.isArray(record.records) || typeof record.hasMore !== "boolean"
        || (filters.history && !record.records.length)) {
        throw new Iso27001ScopeError(translate("invalidRegisterPage"));
      }
      const records = record.records.map((item: unknown) => {
        if (!validRevision(item, kind) || (filters.history && item.id !== filters.history)) {
          throw new Iso27001ScopeError(translate("invalidRegisterRevision"));
        }
        return item;
      });
      return { records, hasMore: record.hasMore };
    },
  });
}

export type Draft = Pick<Revision, "title" | "details" | "response" | "reviewOn" | "status" | "controls"> & {
  ownerMemberId: string;
  note: string;
};

export type Suggestion = {
  source: string;
  title: string;
  details: string;
  response: string;
  vendor: { id: string; name: string } | null;
  owner: PersonRecord | null;
  dismissed: boolean;
};

function validSuggestion(value: unknown): value is Suggestion {
  return isRecord(value) && isSource(value.source) && isValidText(value.title, TITLE_MAX)
    && isValidText(value.details, TEXT_MAX) && isValidText(value.response, TEXT_MAX)
    && typeof value.dismissed === "boolean" && (value.owner === null || person(value.owner))
    && (value.vendor === null || (isRecord(value.vendor) && isProgramRecordId(value.vendor.id)
      && isNonEmptyString(value.vendor.name) && value.source === "vendor:" + value.vendor.id));
}

export function suggestionsKey(access: WorkspaceAccess, kind: Kind) {
  return [...iso27001IsmsKeys.all(access), "registers", kind, "suggestions"] as const;
}

export function registerSuggestions(access: WorkspaceAccess, kind: Kind) {
  return queryOptions({
    queryKey: suggestionsKey(access, kind),
    queryFn: async ({ signal }) => {
      const { record } = await requestScopedJson(path + "/suggestions?kind=" + kind, access, {}, signal);
      if (!Array.isArray(record.suggestions) || !record.suggestions.every(validSuggestion)) {
        throw new Iso27001ScopeError(translate("invalidRegisterSuggestions"));
      }
      return record.suggestions as Suggestion[];
    },
  });
}

export async function setSuggestionDismissed(access: WorkspaceAccess, kind: Kind, source: string, dismissed: boolean,
  signal: AbortSignal) {
  const { record } = await requestScopedJson(path + "/suggestions/dismissals", access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, kind, source, dismissed }),
  }, signal);
  if (record.source !== source || record.dismissed !== dismissed) {
    throw new Iso27001ScopeError(translate("invalidSuggestionReceipt"));
  }
}

export async function saveRevision(access: WorkspaceAccess, kind: Kind, existing: Revision | null,
  draft: Draft, requestId: string, signal: AbortSignal, source?: string) {
  const { controls, note, ...fields } = draft;
  const { record } = await requestScopedJson(existing ? path + "/" + existing.id : path, access, {
    method: existing ? "PUT" : "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ...fields, kind, requestId, workspaceId: access.workspaceId, memberId: access.memberId,
      expectedRevision: existing?.revision, linkedControlIds: controls.map(c => c.id), reviewNote: note || undefined,
      source: existing ? undefined : source,
    }),
  }, signal);
  if (!isProgramRecordId(record.id) || (existing && record.id !== existing.id)
    || record.revision !== (existing?.revision ?? 0) + 1) {
    throw new Iso27001ScopeError(translate("invalidRegisterReceipt"));
  }
  return record.id;
}
