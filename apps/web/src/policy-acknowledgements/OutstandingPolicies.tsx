import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import type { components } from "../generated/schema";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { sessionScopeKey } from "../shared/access";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { EmptyState, InlineFacts, ListRow, PageFailure, RecordPages, Rows, RowSection, RowSections, TightStack } from "../ui/layout";
import { CopyAcknowledgementLink } from "./CopyAcknowledgementLink";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";

type Pending = components["schemas"]["Outstanding"];

async function load(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  const path = "/api/policy-acknowledgements/outstanding" + (before ? `?before=${encodeURIComponent(before)}` : "");
  const response = await requestControlPayload(path, access, { signal }) as components["schemas"]["OutstandingPage"];
  return { items: response.assignments, nextBefore: response.nextBefore };
}

export default function OutstandingPolicies({ access, onScopeError, page, onPageChange }: {
  access: WorkspaceAccess;
  page: number;
  onPageChange: (page: number) => void;
  onScopeError: (error: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const narrow = useIsNarrow();
  const list = usePagedRecordsQuery<Pending>(
    ["outstanding-policies", ...sessionScopeKey(access)],
    (before, signal) => load(access, before, signal), onScopeError, { numbered: true, serverOrder: true, page, onPageChange },
  );
  if (list.status === "loading") return <RegionSkeleton label={t("ack.loadingAcknowledgements")} rows={4} />;
  const failure = list.status === "error" || !list.page
    ? <PageFailure kind="load" title={t("ack.outstandingFailed")} onRetry={() => list.load()} />
    : null;
  if (!list.page) return failure;
  if (!list.page.items.length) return failure ?? <EmptyState variant="first-use">{t("ack.noneOutstanding")}</EmptyState>;

  const byPolicy = new Map<string, [Pending, ...Pending[]]>();
  for (const item of list.page.items) {
    const group = byPolicy.get(item.policyId);
    if (group) group.push(item);
    else byPolicy.set(item.policyId, [item]);
  }

  function delivery(row: Pending) {
    if (!row.directoryOnly) return t("ack.hasAccount");
    if (!row.hasEmail) return t("ack.copyWithoutEmail");
    if (row.emailedAt) return <Trans ns="policies-risks-checks" i18nKey="ack.emailedOn"
      components={{ date: <DateText value={row.emailedAt} /> }} />;
    return t(row.mailPending ? "ack.mailPending" : "ack.notEmailed");
  }

  function overdue(row: Pending) {
    return row.dueOn && row.dueOn < row.asOf && <LifecycleText kind="policy_acknowledgement" state="overdue" />;
  }

  function phoneFacts(row: Pending) {
    return (
      <InlineFacts>
        {overdue(row)}
        {row.dueOn
          ? <Trans ns="policies-risks-checks" i18nKey="ack.dueOn" components={{ date: <DateText value={row.dueOn} /> }} />
          : t("controls-frameworks:noDueDate")}
        {delivery(row)}
        <Trans ns="policies-risks-checks" i18nKey="ack.assignedDate" components={{ date: <DateText value={row.assignedAt} /> }} />
      </InlineFacts>
    );
  }

  return (
    <TightStack>
      {failure}
      <RowSections aria-label={t("ack.outstanding")}>
        {Array.from(byPolicy, ([key, rows]) => (
          <RowSection key={key} label={rows[0].title} count={rows[0].policyCount} compact>
            <Rows kind="assignments" aria-label={rows[0].title}>
              {rows.map((row) => (
                <ListRow key={row.id}
                  title={<Person inline person={{ id: row.id, displayName: row.displayName }} />}
                  status={!narrow && overdue(row)}
                  meta={narrow ? phoneFacts(row) : delivery(row)}
                  date={!narrow && <DueText date={row.dueOn} state="due_soon" asOf={row.asOf} assignmentDate={row.assignedAt} size="supporting" />}
                  menu={row.directoryOnly && (
                    <CopyAcknowledgementLink access={access} id={row.id} onScopeError={list.rejectScope} onRefresh={() => list.load()} />
                  )}
                />
              ))}
            </Rows>
          </RowSection>
        ))}
      </RowSections>
      <RecordPages label={t("ack.recipientPages")} page={list.pageNumber} hasMore={list.hasNext}
        pageSize={REGISTER_PAGE_SIZE} itemCount={list.page.items.length} isDisabled={list.busy} onChange={list.goTo}
        failure={list.pageFailed ? { title: t("ack.recipientPageFailed"), onRetry: list.retryPage } : undefined} />
    </TightStack>
  );
}
