import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import {
  pixel,
  proportional,
  Table,
  TableSelectionToolbar,
  useTableSelection,
  useTableSelectionState,
  type TableColumn,
} from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import ReassignEvidenceRequestDialog from "../controls/ReassignEvidenceRequestDialog";
import { sessionScopeKey } from "../data/queryClient";
import { EvidenceSections } from "../evidence-documents/EvidenceSections";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { EVIDENCE_REQUEST_STATE_LABELS, EvidenceRequestStateText } from "../ui/status/EvidenceRequestStateText";
import DueDateDialog from "./DueDateDialog";
import { NO_OWNER, REGISTER_STATES, parseRegisterRoute, registerQuery, registerSearch, type RegisterFilters, type RegisterState } from "./route";
import {
  changeDueDates,
  listEvidenceRegister,
  reassignRequests,
  requestKey,
  type BulkOutcome,
  type EvidenceRegister as RegisterPage,
  type RegisterRequest,
  type RequestKey,
} from "./transport";

/** Below 640 px a register row stacks its facts under the title (DESIGN.md 4.3). */
const NARROW_QUERY = "(width < 40rem)";

/** Query keys of the evidence register, scoped to the signed-in session. */
export const evidenceRegisterKeys = {
  all: (access: WorkspaceAccess) => ["evidence-register", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, query: string) => [...evidenceRegisterKeys.all(access), query] as const,
};

const SKIP_REASONS = {
  not_open: "It no longer waits for evidence.",
  unchanged: "It already had that value.",
} as const;

function requestCount(count: number) {
  return `${count} ${count === 1 ? "request" : "requests"}`;
}

function RegisterSkeleton() {
  return (
    <VStack gap={3} role="status" aria-busy="true" aria-label="Loading evidence requests">
      {[0, 1, 2].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
    </VStack>
  );
}

function RequestTitle({ request }: { request: RegisterRequest }) {
  const requirements = request.requirements.map((requirement) => `${requirement.framework} ${requirement.identifier}`);
  return (
    <VStack gap={0.5}>
      <Link href={evidenceRequestHref(request.controlId, request.id)}>{request.prompt}</Link>
      <Text type="supporting" color="secondary">
        {[request.controlTitle, ...requirements].join(" · ")}
      </Text>
    </VStack>
  );
}

function LastSubmitted({ request }: { request: RegisterRequest }) {
  return request.lastSubmittedAt
    ? <Text><DateText value={request.lastSubmittedAt} /></Text>
    : <Text color="secondary">Nothing submitted</Text>;
}

/** The count of each state, each a link to the list filtered to it. */
function StateCounts({ page, filters }: { page: RegisterPage; filters: RegisterFilters }) {
  const counts: Record<RegisterState, number> = {
    overdue: page.counts.overdue,
    stale: page.counts.stale,
    due_soon: page.counts.dueSoon,
    never_provided: page.counts.neverProvided,
    collected: page.counts.collected,
  };
  return (
    <MetadataList orientation="horizontal" columns="multi" aria-label="Requests by state">
      {REGISTER_STATES.map((state) => (
        <MetadataListItem key={state} label={EVIDENCE_REQUEST_STATE_LABELS[state]}>
          <Link href={hrefForViewSearch(registerSearch({ ...filters, state: [state] }))}
            aria-label={`${EVIDENCE_REQUEST_STATE_LABELS[state]}: ${requestCount(counts[state])}`}>
            {counts[state]}
          </Link>
        </MetadataListItem>
      ))}
    </MetadataList>
  );
}

type Dialog = { kind: "reassign" | "due" } | null;

function RegisterTable({ access, page, filters, isFetching, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  page: RegisterPage;
  filters: RegisterFilters;
  isFetching: boolean;
  onNavigateSearch: (search: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useMediaQuery(NARROW_QUERY);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [dialog, setDialog] = useState<Dialog>(null);
  const [error, setError] = useState("");
  const [skipped, setSkipped] = useState<BulkOutcome["skipped"]>([]);
  const requestId = useRef<{ key: string; id: string } | null>(null);
  const rows = page.requests;
  const { selectionConfig, selectionState } = useTableSelectionState({
    data: rows,
    idKey: requestKey,
    getIsItemSelectable: (row) => row.awaitingSubmission,
    selectedKeys,
    setSelectedKeys,
  });
  const selection = useTableSelection({ ...selectionConfig, getRowLabel: (row) => row.prompt });
  const plugins = useMemo(() => ({ selection }), [selection]);
  const chosen = rows.filter((row) => selectedKeys.has(requestKey(row)));
  const keys: RequestKey[] = chosen.map((row) => ({ controlId: row.controlId, id: row.id }));
  const subtitle = chosen.length === 1 ? chosen[0]!.controlTitle : `${requestCount(chosen.length)} selected`;

  const mutation = useMutation({
    mutationFn: ({ input, signal }: { input: { assigneeMemberId: string; reason: string } | { dueOn: string; reason: string }; signal: AbortSignal }) => {
      const key = JSON.stringify([keys, input]);
      if (requestId.current?.key !== key) requestId.current = { key, id: crypto.randomUUID() };
      return "assigneeMemberId" in input
        ? reassignRequests(access, keys, input.assigneeMemberId, input.reason, requestId.current.id, signal)
        : changeDueDates(access, keys, input.dueOn, input.reason, requestId.current.id, signal);
    },
    onSuccess: (outcome, { input }) => {
      requestId.current = null;
      setDialog(null);
      setError("");
      setSelectedKeys(new Set());
      setSkipped(outcome.skipped);
      const verb = "assigneeMemberId" in input ? "reassigned" : "given a new due date";
      toast.done(`${requestCount(outcome.updated.length)} ${verb}`);
      void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
    },
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setError(failure instanceof ApiError && failure.status === 422
        ? "That member may not be asked for evidence."
        : "The change could not be saved. Nothing was changed; try again.");
    },
  });

  const columns: TableColumn<RegisterRequest>[] = narrow
    ? [{
      key: "request",
      header: "Request",
      renderCell: (request) => (
        <VStack gap={1}>
          <RequestTitle request={request} />
          <HStack gap={2} vAlign="center" wrap="wrap">
            <Person person={request.assigneeActive ? request.assignee : null} inline />
            <EvidenceRequestStateText state={request.state} />
          </HStack>
          <DueText date={request.dueOn} state="none" prefix="Due" />
        </VStack>
      ),
    }]
    : [
      { key: "request", header: "Request", width: proportional(3, { minWidth: 240 }), renderCell: (request) => <RequestTitle request={request} /> },
      { key: "owner", header: "Owner", width: proportional(1, { minWidth: 132 }), renderCell: (request) => <Person person={request.assigneeActive ? request.assignee : null} /> },
      { key: "state", header: "State", width: pixel(148), renderCell: (request) => <EvidenceRequestStateText state={request.state} /> },
      { key: "dueOn", header: "Due date", width: pixel(132), renderCell: (request) => <DueText date={request.dueOn} state="none" /> },
      { key: "lastSubmittedAt", header: "Last submitted", width: pixel(160), renderCell: (request) => <LastSubmitted request={request} /> },
    ];

  const setFilter = (facet: keyof RegisterFilters, values: string[]) =>
    onNavigateSearch(registerSearch({ ...filters, [facet]: values }));
  const narrowed = Object.values(filters).some((values) => values.length > 0);
  const skippedRows = skipped.map((key) => ({ key, row: rows.find((row) => row.controlId === key.controlId && row.id === key.id) }));

  return (
    <VStack gap={4}>
      <StateCounts page={page} filters={filters} />
      {skipped.length > 0 && (
        <Banner status="warning" title={`${requestCount(skipped.length)} left as they were`}
          description={skippedRows.map(({ key, row }) => `${row?.prompt ?? "A request"}: ${SKIP_REASONS[key.reason]}`).join(" ")}
          isDismissable onDismiss={() => setSkipped([])} />
      )}
      {selectionState.hasSelection ? (
        <TableSelectionToolbar
          selection={selectionState}
          label="Selected requests"
          clearLabel="Unselect all"
          renderSelectionLabel={(count) => `${count} selected`}
          startContent={(
            <>
              <Button label="Reassign" variant="secondary" onClick={() => { setError(""); setDialog({ kind: "reassign" }); }} />
              <Button label="Change due date" variant="secondary" onClick={() => { setError(""); setDialog({ kind: "due" }); }} />
            </>
          )}
        />
      ) : (
        <HStack gap={2} wrap="wrap" vAlign="end">
          <MultiSelector label="State" placeholder="Any" hasClear value={filters.state}
            options={REGISTER_STATES.map((state) => ({ value: state, label: EVIDENCE_REQUEST_STATE_LABELS[state] }))}
            onChange={(values) => setFilter("state", values)} />
          <MultiSelector label="Owner" placeholder="Anyone" hasClear value={filters.owner}
            options={[{ value: NO_OWNER, label: "No owner" },
              ...page.owners.map((owner) => ({ value: owner.id, label: owner.displayName.trim() || owner.id }))
                .sort((left, right) => left.label.localeCompare(right.label))]}
            onChange={(values) => setFilter("owner", values)} />
          <MultiSelector label="Framework" placeholder="Any" hasClear value={filters.framework}
            options={page.frameworks.map((framework) => ({ value: framework.id, label: framework.label }))}
            onChange={(values) => setFilter("framework", values)} />
          <MultiSelector label="Control" placeholder="Any" hasClear value={filters.control}
            options={page.controls.map((control) => ({ value: control.id, label: control.label }))}
            onChange={(values) => setFilter("control", values)} />
          <Text type="supporting" color="secondary" aria-live="polite">
            {`${page.matching} of ${requestCount(page.counts.total)} · earliest due first`}
          </Text>
        </HStack>
      )}
      {rows.length === 0 ? (
        narrowed ? (
          <EmptyState isCompact title="No requests match" description="Change or clear the filters to see more requests." headingLevel={2}
            actions={<Button label="Clear filters" variant="secondary"
              onClick={() => onNavigateSearch(registerSearch({ state: [], owner: [], framework: [], control: [] }))} />} />
        ) : (
          <EmptyState isCompact title="No evidence requests yet" headingLevel={2}
            description="Ask for evidence from a control's Evidence requests; every request then appears here." />
        )
      ) : (
        <Table
          aria-label="Evidence requests"
          aria-busy={isFetching}
          data={rows}
          idKey={requestKey}
          columns={columns}
          plugins={plugins}
          density="compact"
          dividers="rows"
          hasHover
          verticalAlign="middle"
        />
      )}
      {dialog?.kind === "reassign" && (
        <ReassignEvidenceRequestDialog access={access}
          request={{ controlTitle: subtitle, assigneeMemberId: chosen[0]?.assigneeMemberId ?? "", assigneeMemberIds: chosen.map((row) => row.assigneeMemberId) }}
          busy={mutation.isPending} error={error} onAuthFailure={onAccessChange}
          onCancel={() => setDialog(null)}
          onConfirm={(input) => mutation.mutate({ input, signal: new AbortController().signal })} />
      )}
      {dialog?.kind === "due" && (
        <DueDateDialog subtitle={subtitle} busy={mutation.isPending} error={error}
          onCancel={() => setDialog(null)}
          onConfirm={(input) => mutation.mutate({ input, signal: new AbortController().signal })} />
      )}
    </VStack>
  );
}

/** Evidence, Requests: every evidence request of the workspace with its state, owner and due date. */
export default function EvidenceRegister({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = parseRegisterRoute(search);
  const query = registerQuery(route).toString();
  const register = useQuery({
    queryKey: evidenceRegisterKeys.page(access, query),
    queryFn: ({ signal }) => listEvidenceRegister(access, route, bounded(signal)),
    placeholderData: keepPreviousData,
  });
  const failure = register.error;
  useEffect(() => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
  }, [failure, onAccessChange]);
  const filters: RegisterFilters = { state: route.state, owner: route.owner, framework: route.framework, control: route.control };
  const page = register.data;

  return (
    <VStack gap={4}>
      <EvidenceSections current="requests" />
      {register.isError && (
        <Banner status="error" role="alert"
          title={page ? "The evidence requests could not be refreshed." : "The evidence requests could not be loaded."}
          description={page ? "Showing the last loaded list." : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void register.refetch()} />} />
      )}
      {page ? (
        <>
          {/* A new filter or page starts with nothing selected. */}
          <RegisterTable key={query} access={access} page={page} filters={filters} isFetching={register.isFetching}
            onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
          {(route.cursor || page.nextAfter) && (
            <HStack gap={2} justify="end" wrap="wrap">
              {route.cursor && <Button label="First page" variant="ghost" href={hrefForViewSearch(registerSearch(filters))} />}
              {page.nextAfter && (
                <Button label="Next page" variant="secondary" href={hrefForViewSearch(registerSearch(filters, page.nextAfter))} />
              )}
            </HStack>
          )}
        </>
      ) : !register.isError && <RegisterSkeleton />}
    </VStack>
  );
}
