import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import type { components } from "../generated/schema";
import { viewerDay } from "../ui/format";
import { LifecycleText } from "../ui/status/LifecycleText";
import { sessionScopeKey } from "../shared/access";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { EmptyState, ListRow, PageFailure, RecordPages, Rows, RowSection, RowSections, TightStack } from "../ui/layout";
import { AssignmentHead } from "../ui/layout/Rows";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";

type Pending = components["schemas"]["Outstanding"];

async function load(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  const path = "/api/policy-acknowledgements/outstanding" + (before ? `?before=${encodeURIComponent(before)}` : "");
  const response = await requestControlPayload(path, access, { signal }) as components["schemas"]["OutstandingPage"];
  return { items: response.assignments, nextBefore: response.nextBefore };
}

export default function OutstandingPolicies({ access, onScopeError }: {
  access: WorkspaceAccess;
  onScopeError: (error: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const list = usePagedRecordsQuery<Pending>(
    ["outstanding-policies", ...sessionScopeKey(access)],
    (before, signal) => load(access, before, signal), onScopeError, { numbered: true, serverOrder: true },
  );
  const copy = useMutation({
    mutationFn: async (id: string) => {
      const path = `/api/policy-acknowledgements/recipients/${id}/link`;
      const response = await requestControlPayload(path, access, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
        signal: withRequestTimeout(list.mutationSignal()),
      }) as components["schemas"]["IssuedLink"];
      await navigator.clipboard.writeText(response.acknowledgementLink);
    },
    onSuccess: () => toast.done(t("ack.copiedLink")),
    onError: (error) => { if (!list.rejectScope(error)) { toast.failed(t("ack.copyFailed")); list.load(); } },
  });
  if (list.status === "loading") return <RegionSkeleton label={t("ack.loadingAcknowledgements")} rows={4} />;
  const failure = list.status === "error" || !list.page
    ? <PageFailure kind="load" title={t("ack.outstandingFailed")} onRetry={() => list.load()} />
    : null;
  if (!list.page) return failure;
  const first = list.page.items[0];
  if (!first) return failure ?? <EmptyState variant="first-use">{t("ack.noneOutstanding")}</EmptyState>;

  // A policy heading replaces a column of identical titles. Show a shared day just
  // once, or start a new dated group when people joined at different times.
  const byPolicy = new Map<string, [Pending, ...Pending[]]>();
  const days = new Set<string>();
  for (const item of list.page.items) {
    const day = viewerDay(item.assignedAt);
    days.add(day);
    const key = item.policyId + "." + day;
    const group = byPolicy.get(key);
    if (group) group.push(item);
    else byPolicy.set(key, [item]);
  }
  const assigned = (row: Pending) => (
    <Text type="supporting" color="secondary">
      <Trans ns="policies-risks-checks" i18nKey="ack.assignedDate" components={{ date: <DateText value={row.assignedAt} /> }} />
    </Text>
  );
  return (
    <TightStack>
      {failure}
      <AssignmentHead person={t("ack.person")} assigned={days.size === 1 && assigned(first)}
        action={list.page.items.some((row) => row.directoryOnly) ? t("ack.actions") : undefined} />
      <RowSections aria-label={t("ack.outstanding")}>
        {Array.from(byPolicy, ([key, rows]) => (
          <RowSection key={key} label={rows[0].title} meta={days.size > 1 && assigned(rows[0])}>
            <Rows kind="assignments" aria-label={rows[0].title}>
              {rows.map((row) => (
                <ListRow key={row.id}
                  title={<Person inline person={{ id: row.id, displayName: row.displayName }} />}
                  status={row.overdue && <LifecycleText kind="policy_acknowledgement" state="overdue" />}
                  menu={row.directoryOnly && (
                    <Button variant="ghost" icon={<Icon icon="copy" />} label={t("ack.copyLink")}
                      isLoading={copy.isPending && copy.variables === row.id} isDisabled={copy.isPending}
                      onClick={() => copy.mutate(row.id)} />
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
