import {
  Typeahead,
  TypeaheadItem,
  type BaseTypeaheadHandle,
  type SearchableItem,
  type SearchSource,
} from "@astryxdesign/core/Typeahead";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useLayoutEffect, useMemo, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { isAuthError, type ApiError } from "../shared/apiError";
import { TITLE_MAX } from "../shared/limits";
import { formatDateTime, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { MoreMatches } from "../ui/pickers/MoreMatches";
import type { ActivityRecordType } from "./filters";
import {
  listActivityRecords,
  type ActivityEvent,
  type ActivityRecord,
  type ActivityRecordState,
} from "./transport";
import { activityKeys, canReadRecordChoices, isActivityScopeFailure } from "./useWorkspaceActivity";
import { STALE_TIME } from "../shared/queryTiming";
import { testTitle } from "../i18n/testTitles";

type RecordItem = SearchableItem<{ record: ActivityRecord | null; description?: string }>;

/** The server bounds each answer, and the menu shows all of it: no record is dropped unseen. */
const EVERY_RESULT = Number.POSITIVE_INFINITY;

const recordStateLabels: Record<ActivityRecordState, string> = {
  get retired() { return translate("retiredStatus"); },
  get exercise() { return translate("exercise"); },
  get revoked() { return translate("activityRecordRevoked"); },
  get removed() { return translate("removed"); },
  get deleted() { return translate("activityRecordDeleted"); },
};

/** The member the server acts as. It has no record of its own, but events name it. */
const systemItem: RecordItem = { id: "system", get label() { return translate("system"); }, auxiliaryData: { record: null } };

/** Where an event names the record of each type it is about. */
const eventRecordFields: Partial<Record<ActivityRecordType, readonly [id: keyof ActivityEvent, title: keyof ActivityEvent]>> = {
  control: ["controlId", "controlTitle"],
  policy: ["policyId", "policyTitle"],
  document: ["documentId", "documentTitle"],
  check: ["checkId", "checkTitle"],
  engagement: ["auditEngagementId", "auditEngagementTitle"],
  finding: ["externalFindingId", "externalFindingTitle"],
  statement: ["applicabilityStatementId", "statementTitle"],
  scope_entry: ["scopeEntryId", "scopeEntryName"],
  risk: ["riskId", "riskTitle"],
  incident: ["incidentId", "incidentTitle"],
  vulnerability: ["vulnerabilityId", "vulnerabilityTitle"],
  vendor: ["auditItemId", "vendorName"],
  dsr: ["auditItemId", "dsrRef"],
  internal_audit: ["auditItemId", "internalAuditTitle"],
  management_review: ["auditItemId", "managementReviewTitle"],
  nonconformity: ["auditItemId", "nonconformityTitle"],
  custom_rule: ["customRuleId", "customRuleTitle"],
  test: ["testRuleId", "testTitle"],
};

/** Whether the record carries a test's title, which the server writes in English. */
const namesTest = (recordType: ActivityRecordType) => recordType === "check" || recordType === "test";

function eventRecordTitle(recordType: ActivityRecordType, recordId: string, events: readonly ActivityEvent[]): string | null {
  const fields = eventRecordFields[recordType];
  if (!fields) return null;
  const [idField, titleField] = fields;
  for (const event of events) {
    const title = event[titleField];
    if (event[idField] === recordId && typeof title === "string") return namesTest(recordType) ? testTitle(title) : title;
  }
  return null;
}

function recordLabel(recordType: ActivityRecordType, record: ActivityRecord): string {
  const title = record.title.trim();
  if (namesTest(recordType)) return testTitle(title) || record.id;
  return title || (recordType === "member" ? translate("activityRecordUnnamed") : record.id);
}

/**
 * Offers records with what tells them apart under the title: the state a register hides them by, a time for a check,
 * which repeats its title on every run, or for records that share a title, and the server's identifying detail.
 */
function toItems(recordType: ActivityRecordType, records: readonly ActivityRecord[]): RecordItem[] {
  const labels = records.map((record) => recordLabel(recordType, record));
  const seen = new Set<string>();
  const repeated = new Set<string>();
  for (const label of labels) (seen.has(label) ? repeated : seen).add(label);
  return records.map((record, index) => {
    const label = labels[index] ?? record.id;
    const time = record.recordedAt === null
      ? null
      : recordType === "check"
        ? formatDateTime(record.recordedAt)
        : repeated.has(label) ? translate("activityRecordCreated", { date: formatDateTime(record.recordedAt) }) : null;
    // The detail is last: a long one is cut off on a narrow screen, and the time must still tell two runs apart.
    const description = [record.state && recordStateLabels[record.state], time, record.detail].filter(Boolean).join(" · ");
    return { id: record.id, label, auxiliaryData: { record, description: description || undefined } };
  });
}

export type ActivityRecordFilterState = {
  /** The record the filter is set to, or null while there is none or its name is being read. */
  selected: RecordItem | null;
  /** What the selected record is called wherever the filter is described; null when there is none. */
  selectedLabel: string | null;
  isNaming: boolean;
  source: SearchSource<RecordItem>;
  hasMore: boolean;
  /** Which read failed: the list to choose from, or the selected record's name. */
  failure: "list" | "selected" | null;
  isRetrying: boolean;
  retry: () => void;
  remember: (item: RecordItem | null) => void;
  inputRef: RefObject<HTMLInputElement | null>;
  menuRef: RefObject<BaseTypeaheadHandle | null>;
};

/**
 * The state behind Activity's Record filter. Records are searched on the server, one bounded answer per search, so
 * every record of the type can be found however many there are, and none is read before the filter is opened. Only the
 * record the URL already names is read on its own, to show its title. A refused or foreign answer is handed to the
 * session boundary and never shown as an empty list.
 */
export function useActivityRecordFilter({ access, recordType, recordId, events, enabled, onAccessChange }: {
  access: WorkspaceAccess;
  recordType: ActivityRecordType | null;
  recordId: string | null;
  events: readonly ActivityEvent[];
  enabled: boolean;
  onAccessChange: (error?: ApiError) => void;
}): ActivityRecordFilterState {
  const queryClient = useQueryClient();
  const canRead = recordType !== null && canReadRecordChoices(access, recordType);
  const inputRef = useRef<HTMLInputElement>(null);
  const menuRef = useRef<BaseTypeaheadHandle>(null);
  // What the last finished search of this session and type said; a change of either forgets it.
  const listKey = JSON.stringify([...sessionScopeKey(access), recordType]);
  const [answer, setAnswer] = useState({ listKey, failed: false, hasMore: false });
  const list = answer.listKey === listKey ? answer : { failed: false, hasMore: false };
  const latest = useRef({ access, onAccessChange });
  latest.current = { access, onAccessChange };

  const isSystem = recordType === "member" && recordId === systemItem.id;
  const naming = useQuery({
    queryKey: activityKeys.record(access, recordType, recordId),
    enabled: enabled && canRead && recordId !== null && !isSystem,
    staleTime: STALE_TIME.standard,
    queryFn: async ({ signal }) => {
      if (recordType === null || recordId === null) return null;
      const { records } = await listActivityRecords(access, recordType, { recordId }, signal);
      return records[0] ?? null;
    },
  });
  // The session boundary itself settles a 401 or 403 of any query.
  const isForeign = isActivityScopeFailure(naming.error) && !isAuthError(naming.error);
  useLayoutEffect(() => {
    if (isForeign) latest.current.onAccessChange();
  }, [isForeign]);

  const source = useMemo<SearchSource<RecordItem>>(() => {
    let controller: AbortController | null = null;
    const read = async (query: string): Promise<RecordItem[]> => {
      controller?.abort();
      if (recordType === null) return [];
      const own = new AbortController();
      controller = own;
      // The server refuses a control character, which a pasted title can carry, and a longer search.
      const search = query.replace(/\p{Cc}+/gu, " ").trim().slice(0, TITLE_MAX);
      try {
        const page = await listActivityRecords(latest.current.access, recordType, { search }, own.signal);
        if (own.signal.aborted) return [];
        setAnswer({ listKey, failed: false, hasMore: page.hasMore });
        const items = toItems(recordType, page.records);
        return recordType === "member" && systemItem.label.toLowerCase().includes(search.toLowerCase())
          ? [systemItem, ...items]
          : items;
      } catch (failure) {
        if (own.signal.aborted) return [];
        // An empty menu would read as no records, so a failed read leaves none open.
        menuRef.current?.close();
        if (isActivityScopeFailure(failure)) {
          latest.current.onAccessChange(isAuthError(failure) ? failure : undefined);
        } else {
          setAnswer({ listKey, failed: true, hasMore: false });
        }
        throw failure;
      }
    };
    return { search: read, bootstrap: () => read(""), cancel: () => controller?.abort() };
    // `listKey` stands for the session and the record type together.
  }, [listKey, recordType]);

  const record = isForeign ? null : (naming.data ?? null);
  const eventTitle = recordType !== null && recordId !== null ? eventRecordTitle(recordType, recordId, events) : null;
  let selected: RecordItem | null = null;
  let selectedLabel: string | null = null;
  if (recordType !== null && recordId !== null) {
    if (isSystem) selected = systemItem;
    else if (record) selected = { id: recordId, label: recordLabel(recordType, record) };
    selectedLabel = selected?.label ?? eventTitle ?? (recordType === "member" ? translate("unknownMember") : recordId);
    // Until the name is known the field says it is loading; a record that cannot be named keeps its place.
    if (!naming.isLoading) selected ??= { id: recordId, label: selectedLabel };
  }

  // A title an event on this page carries names the record as well, so nothing is missing then.
  const namingFailed = naming.isError && !isForeign && !isAuthError(naming.error) && eventTitle === null;
  const { refetch } = naming;
  return {
    selected,
    selectedLabel,
    isNaming: naming.isLoading,
    source,
    hasMore: list.hasMore,
    failure: list.failed ? "list" : namingFailed ? "selected" : null,
    isRetrying: namingFailed && naming.isFetching,
    retry: () => {
      if (namingFailed) void refetch();
      if (!list.failed) return;
      const input = inputRef.current;
      // Filters collapsed on a narrow screen have no list to open; it is read when they are opened again.
      if (input === null || input.getClientRects().length === 0) {
        setAnswer({ listKey, failed: false, hasMore: false });
        return;
      }
      const text = input.value;
      const hadFocus = input.ownerDocument.activeElement === input;
      // A click on the field, as a person would make: it also brings back the search box that the chosen record's name
      // covers. The field then reads the list itself when it gains focus with no text, or when the click put a new text
      // in it. Only when it did neither is the list opened here, so one Retry sends one request.
      input.parentElement?.click();
      if (input.value === text && (text !== "" || hadFocus)) menuRef.current?.open();
    },
    remember: (item) => {
      const picked = item?.auxiliaryData?.record;
      if (picked) queryClient.setQueryData(activityKeys.record(access, recordType, picked.id), picked);
    },
    inputRef,
    menuRef,
  };
}

/**
 * Picks the one record Activity is filtered by (DESIGN.md pattern 9, the record choice of 5.1 `RecordSelect`): an
 * Astryx `Typeahead` that opens with the first records of the type and asks the server again for each search.
 */
export function ActivityRecordFilter({ recordType, filter, isLabelHidden = false, onChange }: {
  recordType: ActivityRecordType;
  /** True in the toolbar, where the placeholder names the field; `FilterBar` shows the label once the field is in its menu. */
  isLabelHidden?: boolean;
  filter: ActivityRecordFilterState;
  onChange: (recordId: string | null) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const records = t(`activityRecords.${recordType}.plural`);
  const listFailure = filter.failure === "list" ? t("activityRecordListError", { records }) : null;
  return (
    <Typeahead<RecordItem>
      // A new record type starts with an empty search and an empty list.
      key={recordType}
      ref={filter.inputRef}
      handleRef={filter.menuRef}
      label={t("record")}
      isLabelHidden={isLabelHidden}
      placeholder={filter.isNaming ? t("activityRecordLoading") : t("activityRecordAll", { records })}
      searchSource={filter.source}
      value={filter.selected}
      onChange={(item) => {
        filter.remember(item);
        onChange(item?.id ?? null);
      }}
      hasEntriesOnFocus
      hasClear
      maxMenuItems={EVERY_RESULT}
      startIcon="search"
      emptySearchText={listFailure ?? t("activityRecordNone", { record: t(`activityRecords.${recordType}.singular`) })}
      // The page's banner states the failure and offers Retry; the field is only marked invalid, so the row keeps its height.
      status={listFailure === null ? undefined : { type: "error" }}
      menu={{
        role: "listbox",
        render: ({ listbox, isEmptySearch }) => (
          <>
            {listbox}
            {filter.hasMore && !isEmptySearch && (
              <MoreMatches>{t("activityRecordMore", { records })}</MoreMatches>
            )}
          </>
        ),
      }}
      renderItem={(item) => <TypeaheadItem item={item} description={item.auxiliaryData?.description} />}
    />
  );
}
