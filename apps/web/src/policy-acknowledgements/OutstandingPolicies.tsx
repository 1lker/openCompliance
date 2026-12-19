import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import type { components } from "../generated/schema";
import { policyRecordHref } from "../policies/policyRoute";
import { sessionScopeKey } from "../shared/access";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { InlineRow, ItemLines, PageFailure, RecordPages, RegisterTable } from "../ui/layout";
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
  const person = (row: Pending) => <Person person={{ id: row.id, displayName: row.displayName }} />;
  const policy = (row: Pending) => <Link href={policyRecordHref(row.policyId, { tab: "acknowledgements" })}>{row.title}</Link>;
  const action = (row: Pending) => row.directoryOnly && (
    <Button variant="ghost" label={t("ack.copyLink")} isLoading={copy.isPending && copy.variables === row.id}
      isDisabled={copy.isPending} onClick={() => copy.mutate(row.id)} />
  );
  const wide: TableColumn<Pending>[] = [
    { key: "person", header: t("ack.person"), width: proportional(2, { minWidth: 160 }), renderCell: person },
    { key: "policy", header: t("policies.policy"), width: proportional(3, { minWidth: 200 }), renderCell: policy },
    { key: "since", header: t("ack.since"), width: pixel(140), renderCell: (row) => <DateText value={row.assignedAt} /> },
    { key: "link", header: t("ack.actions"), width: pixel(144), renderCell: action },
  ];
  const narrow: TableColumn<Pending>[] = [{
    key: "assignment", header: t("ack.outstanding"), width: proportional(1, { minWidth: 0 }),
    renderCell: (row) => (
      <ItemLines lead={<InlineRow justify="between">{person(row)}{action(row)}</InlineRow>} supporting={policy(row)}
        body={<Text type="supporting" color="secondary"><Trans ns="policies-risks-checks" i18nKey="ack.assignedDate" components={{ date: <DateText value={row.assignedAt} /> }} /></Text>} />
    ),
  }];
  if (list.status === "loading") return <RegionSkeleton label={t("ack.loadingAcknowledgements")} rows={4} />;
  if (!list.page) return <PageFailure kind="load" title={t("ack.outstandingFailed")} onRetry={() => list.load()} />;
  if (!list.page.items.length) return <EmptyState isCompact headingLevel={3} title={t("ack.noneOutstanding")} />;
  return (
    <RegisterTable kind="records" aria-label={t("ack.outstanding")} data={list.page.items} idKey="id"
      columns={wide} narrowColumns={narrow} emptyState={false}
      pagination={<RecordPages label={t("ack.recipientPages")} page={list.pageNumber} hasMore={list.hasNext}
        pageSize={REGISTER_PAGE_SIZE} itemCount={list.page.items.length} isDisabled={list.busy} onChange={list.goTo}
        failure={list.pageFailed ? { title: t("ack.recipientPageFailed"), onRetry: list.retryPage } : undefined} />}
    />
  );
}
