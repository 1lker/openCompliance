import { AssignmentControls } from "./AssignmentControls";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import type { components } from "../generated/schema";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { policyListSearch, policyRecordHref } from "../policies/policyRoute";
import { sessionScopeKey } from "../shared/access";
import { REGISTER_PAGE_SIZE, TITLE_MAX } from "../shared/limits";
import { useIsNarrow, useMediaQuery } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { CountLinks, EmptyState, InlineFacts, ItemLines, ListRow, PageFailure, RecordPages, Rows, RowSection, RowSections, TightStack } from "../ui/layout";
import { RowColumnHeadings } from "../ui/layout/Rows";
import { GroupedFilterBar } from "../ui/layout/FilterBar";
import { hrefForViewSearch } from "../routes/paths";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";

type AssignmentFilter = "all" | "overdue" | "manual";
type Pending = components["schemas"]["Outstanding"];
type Page = components["schemas"]["OutstandingPage"];

function address(byPerson: boolean, filter: AssignmentFilter, query: string, page = 1) {
  const params = new URLSearchParams(policyListSearch("", "acknowledgements", page));
  if (byPerson) params.set("group", "person");
  if (filter !== "all") params.set("show", filter);
  if (query) params.set("find", query);
  return "?" + params;
}

async function load(access: WorkspaceAccess, byPerson: boolean, filter: AssignmentFilter, q: string,
  before: string | null, signal: AbortSignal) {
  const params = new URLSearchParams();
  if (byPerson) params.set("byPerson", "true");
  if (filter !== "all") params.set("filter", filter);
  if (q) params.set("q", q);
  if (before) params.set("before", before);
  const path = "/api/policy-acknowledgements/outstanding" + (params.size ? "?" + params : "");
  const { assignments, nextBefore, totalCount, overdueCount, manualCount } =
    await requestControlPayload(path, access, { signal }) as Page;
  return { items: assignments, nextBefore, totalCount, overdueCount, manualCount };
}

export function useAssignmentView(search: string, navigate: (next: string) => void) {
  const params = new URLSearchParams(search);
  const byPerson = params.get("group") === "person";
  const show = params.get("show");
  const filter: AssignmentFilter = show === "overdue" || show === "manual" ? show : "all";
  const query = (params.get("find") ?? "").trim().slice(0, TITLE_MAX);
  const box = useDebouncedSearch(query, (value) => navigate(address(byPerson, filter, value)),
    { maxLength: TITLE_MAX, discardOn: search });
  return { byPerson, filter, query, box };
}

type AssignmentView = ReturnType<typeof useAssignmentView>;

export function AssignmentSearch({ view, navigate }: { view: AssignmentView; navigate: (next: string) => void }) {
  const { t } = useTranslation("policies-risks-checks");
  const { byPerson, filter, box } = view;
  return (
    <GroupedFilterBar label={t("ack.groupBy")} searchLabel={t("ack.searchPending")}
      search={{ value: box.draft, onChange: box.onChange, onKeyDown: box.onKeyDown }}
      options={[{ value: "policy", label: t("ack.byPolicy") }, { value: "person", label: t("ack.byPerson") }]}
      value={byPerson ? "person" : "policy"}
      onChange={(group) => navigate(address(group === "person", filter, box.takeCommittedDraft()))} />
  );
}

export default function OutstandingPolicies({ access, onScopeError, page, view, navigate, onOpenPolicy }: {
  access: WorkspaceAccess;
  page: number;
  view: AssignmentView;
  navigate: (next: string) => void;
  onOpenPolicy: (id: string) => void;
  onScopeError: (error: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const narrow = useIsNarrow();
  const hasDateHeaders = useMediaQuery("(width >= 68rem)");
  const { byPerson, filter, query, box } = view;
  const list = usePagedRecordsQuery<Pending, Awaited<ReturnType<typeof load>>>(
    ["outstanding-policies", ...sessionScopeKey(access), byPerson, filter, query],
    (before, signal) => load(access, byPerson, filter, query, before, signal), onScopeError,
    { numbered: true, serverOrder: true, page, onPageChange: (next) => navigate(address(byPerson, filter, query, next)) },
  );

  function delivery(row: Pending) {
    if (!row.directoryOnly) return t("ack.hasAccount");
    if (!row.hasEmail) return t("ack.copyWithoutEmail");
    if (row.emailedAt) return <Trans ns="policies-risks-checks" i18nKey="ack.emailedOn"
      components={{ date: <DateText value={row.emailedAt} /> }} />;
    return t(row.mailPending ? "ack.mailPending" : "ack.notEmailed");
  }

  function version(row: Pending) {
    return <InlineFacts>
      {t("ack.revision", { number: formatInlineCount(row.revision) })}
      {row.roundNumber !== null && t("ack.round", { number: formatInlineCount(row.roundNumber) })}
    </InlineFacts>;
  }

  function assignment(row: Pending) {
    const status = <LifecycleText kind="policy_acknowledgement" state={row.dueOn && row.dueOn < row.asOf ? "overdue" : "pending"} />;
    const person = <Person inline person={{ id: row.personId, displayName: row.displayName }} />;
    const facts = <InlineFacts>
      {status}
      {row.dueOn ? <Trans ns="policies-risks-checks" i18nKey="ack.dueOn" components={{ date: <DateText value={row.dueOn} /> }} />
        : t("ack.noDueDate")}
      {delivery(row)}
      <Trans ns="policies-risks-checks" i18nKey="ack.assignedDate" components={{ date: <DateText value={row.assignedAt} /> }} />
    </InlineFacts>;
    return (
      <ListRow key={row.id}
        title={byPerson ? <ItemLines lead={row.title} supporting={version(row)} /> : person}
        href={policyRecordHref(row.policyId, { tab: "acknowledgements" })}
        onActivate={() => onOpenPolicy(row.policyId)}
        status={!narrow && status}
        meta={narrow ? facts : delivery(row)}
        date={!narrow && <DueText date={row.dueOn} state="due_soon" asOf={row.asOf} assignmentDate={row.assignedAt} hasDateHeaders={hasDateHeaders} size="supporting" />}
        menu={<AssignmentControls access={access} row={row} onScopeError={list.rejectScope} onRefresh={() => list.load()} />}
      />
    );
  }

  const groups = new Map<string, [Pending, ...Pending[]]>();
  for (const row of list.page?.items ?? []) {
    const key = byPerson ? row.personId : row.policyId;
    const group = groups.get(key);
    if (group) group.push(row);
    else groups.set(key, [row]);
  }
  const choices = [
    ["all", t("policies.all"), list.sourcePage?.totalCount ?? 0],
    ["overdue", t("ack.overdue"), list.sourcePage?.overdueCount ?? 0],
    ["manual", t("ack.manual"), list.sourcePage?.manualCount ?? 0],
  ] as const;
  const filtered = !!query || filter !== "all";
  return (
    <TightStack>
      {list.sourcePage && <CountLinks asFilters aria-label={t("ack.outstanding")} items={choices.map(([key, label, count]) => ({
        id: key, label, count, isCurrent: key === filter,
        href: hrefForViewSearch(address(byPerson, key, query)),
        onClick: (event) => {
          if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
          event.preventDefault();
          navigate(address(byPerson, key, box.takeCommittedDraft()));
        },
      }))} />}
      {list.status === "loading" && <RegionSkeleton label={t("ack.loadingAcknowledgements")} rows={4} />}
      {list.status === "error" && <PageFailure kind="load" title={t("ack.outstandingFailed")} onRetry={() => list.load()} />}
      {list.page && !groups.size && list.status === "ready" && (
        <EmptyState variant={filtered ? "no-results" : "first-use"} action={filtered && <Button variant="secondary" label={t("ack.clearFilters")}
          onClick={() => { box.reset(); navigate(address(byPerson, "all", "")); }} />}>
          {t(filtered ? "ack.noPendingMatches" : "ack.noneOutstanding")}
        </EmptyState>
      )}
      {list.page && groups.size > 0 && <>
        <RowColumnHeadings kind="assignments" labels={[t(byPerson ? "ack.policyName" : "ack.person"),
          t("ack.delivery"), t("ack.assigned"), t("ack.due"), t("ack.status"), t("ack.actions")]} />
        <RowSections aria-label={t("ack.outstanding")}>
          {Array.from(groups, ([key, rows]) => {
            const first = rows[0];
            const label = byPerson ? first.displayName : first.title;
            return (
              <RowSection key={key} label={byPerson ? <Person inline person={{ id: key, displayName: label }} /> : label}
                count={first.groupCount} compact meta={!byPerson && version(first)}
                help={!byPerson && <Button variant="ghost" isIconOnly icon={<Icon icon="oc:goTo" />}
                  label={t("ack.openRoster")} tooltip={t("ack.openRoster")} onClick={() => onOpenPolicy(first.policyId)} />}>
                <Rows kind="assignments" aria-label={label}>{rows.map(assignment)}</Rows>
              </RowSection>
            );
          })}
        </RowSections>
        <RecordPages label={t("ack.recipientPages")} page={list.pageNumber} hasMore={list.hasNext}
          pageSize={REGISTER_PAGE_SIZE} itemCount={list.page.items.length} isDisabled={list.busy} onChange={list.goTo}
          failure={list.pageFailed ? { title: t("ack.recipientPageFailed"), onRetry: list.retryPage } : undefined} />
      </>}
    </TightStack>
  );
}
