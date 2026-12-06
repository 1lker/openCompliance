import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import {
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
import { ControlApiError } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { EvidenceSections } from "../evidence-documents/EvidenceSections";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { NO_OWNER_LABEL, Person } from "../ui/Person";
import { personName } from "../ui/personName";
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

/** A request a bulk action left as it was, named as the register showed it when the action ran. */
type Skipped = BulkOutcome["skipped"][number] & { prompt: string | undefined };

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

/** Why a row has no checkbox: a bulk action changes only requests that still wait for evidence (DESIGN.md pattern 10). */
const NOT_SELECTABLE = "No longer waits for evidence";

/**
 * The request's prompt, then one supporting line: its control and framework requirements, below 640 px its owner, why it
 * cannot be selected when it no longer waits for evidence, and below 640 px when something was last submitted (the columns
 * the narrow row has not).
 */
function RequestTitle({ request, narrow = false }: { request: RegisterRequest; narrow?: boolean }) {
  const requirements = request.requirements.map((requirement) => `${requirement.framework} ${requirement.identifier}`);
  const owner = narrow ? [request.assigneeActive ? personName(request.assignee) : NO_OWNER_LABEL] : [];
  const facts = [request.controlTitle, ...requirements, ...owner, ...(request.awaitingSubmission ? [] : [NOT_SELECTABLE])].join(" · ");
  return (
    <VStack gap={0.5}>
      <Link href={evidenceRequestHref(request.controlId, request.id)}>{request.prompt}</Link>
      <Text type="supporting" color="secondary">
        {facts}
        {narrow && request.lastSubmittedAt && <> · Submitted <DateText value={request.lastSubmittedAt} /></>}
      </Text>
    </VStack>
  );
}

function LastSubmitted({ request }: { request: RegisterRequest }) {
  return request.lastSubmittedAt
    ? <Text><DateText value={request.lastSubmittedAt} /></Text>
    : <Text color="secondary">Nothing submitted</Text>;
}

/** Below 640 px a row has three layers (DESIGN.md 4.3): the title, its supporting line with the owner, then state and due date. */
function NarrowRow({ request }: { request: RegisterRequest }) {
  return (
    <VStack gap={1}>
      <RequestTitle request={request} narrow />
      <HStack gap={3} vAlign="center" wrap="wrap">
        <EvidenceRequestStateText state={request.state} />
        <DueText date={request.dueOn} state="none" prefix="Due" />
      </HStack>
    </VStack>
  );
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

/** A bulk dialog and the requests it was opened for: a refetch under it cannot change them. */
type Dialog = { kind: "reassign" | "due"; requests: RegisterRequest[] } | null;
type BulkInput = { assigneeMemberId: string; reason: string } | { dueOn: string; reason: string };

function failureMessage(failure: unknown) {
  if (failure instanceof ControlApiError && failure.code === "invalid_due_date") return "Choose today or a later UTC date.";
  if (failure instanceof ApiError && failure.status === 422) return "That member may not be asked for evidence.";
  return "The change could not be saved. Nothing was changed; try again.";
}

/** The filter row (DESIGN.md 4.3): one `MultiSelector` per facet, then the count and the order at its end. */
function Filters({ page, filters, onFilter }: {
  page: RegisterPage;
  filters: RegisterFilters;
  onFilter: (facet: keyof RegisterFilters, values: string[]) => void;
}) {
  return (
    <HStack gap={3} wrap="wrap" vAlign="center" justify="between">
      <HStack gap={2} wrap="wrap" vAlign="center">
        <MultiSelector label="State" isLabelHidden placeholder="Any state" hasClear value={filters.state}
          options={REGISTER_STATES.map((state) => ({ value: state, label: EVIDENCE_REQUEST_STATE_LABELS[state] }))}
          onChange={(values) => onFilter("state", values)} />
        <MultiSelector label="Owner" isLabelHidden placeholder="Any owner" hasClear value={filters.owner}
          options={[{ value: NO_OWNER, label: NO_OWNER_LABEL },
            ...page.owners.map((owner) => ({ value: owner.id, label: personName(owner) }))
              .sort((left, right) => left.label.localeCompare(right.label))]}
          onChange={(values) => onFilter("owner", values)} />
        <MultiSelector label="Framework" isLabelHidden placeholder="Any framework" hasClear value={filters.framework}
          options={page.frameworks.map((framework) => ({ value: framework.id, label: framework.label }))}
          onChange={(values) => onFilter("framework", values)} />
        <MultiSelector label="Control" isLabelHidden placeholder="Any control" hasClear value={filters.control}
          options={page.controls.map((control) => ({ value: control.id, label: control.label }))}
          onChange={(values) => onFilter("control", values)} />
      </HStack>
      <Text type="supporting" color="secondary" aria-live="polite">
        {`${page.matching} of ${requestCount(page.counts.total)} · earliest due first`}
      </Text>
    </HStack>
  );
}

function RegisterTable({ access, page, query, filters, onFirstPage, isFetching, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  page: RegisterPage;
  /** The register query this page answers; a new one starts with nothing selected. */
  query: string;
  filters: RegisterFilters;
  /** Whether this page follows a cursor, so an empty page is not an empty register. */
  onFirstPage: boolean;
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
  const [skipped, setSkipped] = useState<Skipped[]>([]);
  // A new filter or page starts with nothing selected and no earlier result, without remounting the filter row.
  const [shownQuery, setShownQuery] = useState(query);
  if (shownQuery !== query) {
    setShownQuery(query);
    setSelectedKeys(new Set());
    setSkipped([]);
    setDialog(null);
  }
  const requestId = useRef<{ key: string; id: string } | null>(null);
  const inflight = useRef<AbortController | null>(null);
  useEffect(() => () => inflight.current?.abort(), []);
  const rows = page.requests;
  const { selectionConfig, selectionState } = useTableSelectionState({
    data: rows,
    idKey: requestKey,
    getIsItemSelectable: (row) => row.awaitingSubmission,
    selectedKeys,
    setSelectedKeys,
  });
  const selection = useTableSelection({ ...selectionConfig, getRowLabel: (row) => row.prompt, hasRowHighlight: false });
  const plugins = useMemo(() => ({ selection }), [selection]);
  const chosen = rows.filter((row) => selectedKeys.has(requestKey(row)));
  const targets = dialog?.requests ?? [];
  const subtitle = targets.length === 1 ? targets[0]!.controlTitle : `${requestCount(targets.length)} selected`;

  const mutation = useMutation({
    mutationFn: ({ input, requests, signal }: { input: BulkInput; requests: RegisterRequest[]; signal: AbortSignal }) => {
      const keys: RequestKey[] = requests.map((row) => ({ controlId: row.controlId, id: row.id }));
      const key = JSON.stringify([keys, input]);
      if (requestId.current?.key !== key) requestId.current = { key, id: crypto.randomUUID() };
      return "assigneeMemberId" in input
        ? reassignRequests(access, keys, input.assigneeMemberId, input.reason, requestId.current.id, signal)
        : changeDueDates(access, keys, input.dueOn, input.reason, requestId.current.id, signal);
    },
    onSuccess: (outcome, { input, requests }) => {
      requestId.current = null;
      setDialog(null);
      setError("");
      setSelectedKeys(new Set());
      setSkipped(outcome.skipped.map((key) => ({
        ...key,
        prompt: requests.find((row) => row.controlId === key.controlId && row.id === key.id)?.prompt,
      })));
      if (outcome.updated.length > 0) {
        toast.done(`${requestCount(outcome.updated.length)} ${"assigneeMemberId" in input ? "reassigned" : "given a new due date"}`);
      }
      void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
    },
    onError: (failure) => {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setError(failureMessage(failure));
    },
  });

  function run(input: BulkInput) {
    if (targets.length === 0) return;
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    mutation.mutate({ input, requests: targets, signal: bounded(controller.signal) });
  }

  function open(kind: "reassign" | "due") {
    if (chosen.length === 0) return;
    setError("");
    setDialog({ kind, requests: chosen });
  }

  const columns: TableColumn<RegisterRequest>[] = narrow
    ? [{ key: "request", header: "Request", renderCell: (request) => <NarrowRow request={request} /> }]
    : [
      { key: "request", header: "Request", width: proportional(3), renderCell: (request) => <RequestTitle request={request} /> },
      { key: "owner", header: "Owner", width: proportional(2), renderCell: (request) => <Person person={request.assigneeActive ? request.assignee : null} /> },
      { key: "state", header: "State", width: proportional(2), renderCell: (request) => <EvidenceRequestStateText state={request.state} /> },
      { key: "dueOn", header: "Due date", width: proportional(2), renderCell: (request) => <DueText date={request.dueOn} state="none" /> },
      { key: "lastSubmittedAt", header: "Last submitted", width: proportional(2), renderCell: (request) => <LastSubmitted request={request} /> },
    ];

  const narrowed = Object.values(filters).some((values) => values.length > 0);
  const toolbar = selectionState.hasSelection && (
    <TableSelectionToolbar
      className="oc-selection-toolbar"
      selection={selectionState}
      label="Selected requests"
      clearLabel="Unselect all"
      renderSelectionLabel={(count) => `${count} selected`}
      startContent={narrow ? (
        <>
          <Button label="Reassign" variant="secondary" onClick={() => open("reassign")} />
          <MoreMenu label="More actions for the selected requests" items={[{ label: "Change due date", onClick: () => open("due") }]} />
        </>
      ) : (
        <>
          <Button label="Reassign" variant="secondary" onClick={() => open("reassign")} />
          <Button label="Change due date" variant="secondary" onClick={() => open("due")} />
        </>
      )}
    />
  );

  return (
    <VStack gap={4}>
      <StateCounts page={page} filters={filters} />
      {skipped.length > 0 && (
        <Banner status="warning" title={`${requestCount(skipped.length)} left as they were`}
          description={skipped.map(({ prompt, reason }) => `${prompt ?? "A request"}: ${SKIP_REASONS[reason]}`).join(" ")}
          isDismissable onDismiss={() => setSkipped([])} />
      )}
      {toolbar && !narrow ? toolbar : (
        <Filters page={page} filters={filters} onFilter={(facet, values) => onNavigateSearch(registerSearch({ ...filters, [facet]: values }))} />
      )}
      {rows.length === 0 ? (
        !onFirstPage && page.matching > 0 ? (
          <EmptyState isCompact title="No requests on this page" headingLevel={2}
            description="The requests changed since this page was read; they start again on the first page."
            actions={<Link href={hrefForViewSearch(registerSearch(filters))}>Go to the first page</Link>} />
        ) : narrowed ? (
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
      {narrow && toolbar}
      {dialog?.kind === "reassign" && (
        <ReassignEvidenceRequestDialog access={access}
          request={{ controlTitle: subtitle, assigneeMemberId: targets[0]?.assigneeMemberId ?? "",
            assigneeMemberIds: targets.map((row) => (row.assigneeActive ? row.assigneeMemberId : "")) }}
          busy={mutation.isPending} error={error} onAuthFailure={onAccessChange}
          onCancel={() => setDialog(null)}
          onConfirm={run} />
      )}
      {dialog?.kind === "due" && (
        <DueDateDialog subtitle={subtitle} count={targets.length} busy={mutation.isPending} error={error}
          onCancel={() => setDialog(null)}
          onConfirm={run} />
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
  // The register pages forward by cursor: the page before a later one is reached from the first page.
  const pageNumber = route.cursor ? 2 : 1;
  const nextAfter = page?.nextAfter ?? null;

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
          <RegisterTable access={access} page={page} query={query} filters={filters} onFirstPage={!route.cursor}
            isFetching={register.isFetching} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
          {(route.cursor || nextAfter) && (
            <Pagination variant="none" label="Evidence request pages" page={pageNumber} hasMore={nextAfter !== null}
              onChange={() => undefined}
              getPageHref={(target) => hrefForViewSearch(target < pageNumber || !nextAfter
                ? registerSearch(filters)
                : registerSearch(filters, nextAfter))} />
          )}
        </>
      ) : !register.isError && <RegisterSkeleton />}
    </VStack>
  );
}
