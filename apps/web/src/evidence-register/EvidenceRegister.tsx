import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import {
  proportional,
  TableSelectionToolbar,
  useTableSelection,
  useTableSelectionState,
  type TableColumn,
} from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ReassignEvidenceRequestDialog from "../controls/ReassignEvidenceRequestDialog";
import { EvidenceSections } from "../evidence-documents/EvidenceSections";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { hrefForViewSearch } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import {
  ContentStack,
  Facts,
  FilterBar,
  InlineRow,
  Page,
  RegisterTable,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
  TightStack,
} from "../ui/layout";
import { NO_OWNER_LABEL, Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { PageSkeleton } from "../ui/states/PageSkeleton";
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
    <TightStack>
      <Link href={evidenceRequestHref(request.controlId, request.id)}>{request.prompt}</Link>
      <Text type="supporting" color="secondary">
        {facts}
        {narrow && request.lastSubmittedAt && <> · Submitted <DateText value={request.lastSubmittedAt} /></>}
      </Text>
    </TightStack>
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
    <TightStack>
      <RequestTitle request={request} narrow />
      <InlineRow>
        <EvidenceRequestStateText state={request.state} />
        <DueText date={request.dueOn} state="none" prefix="Due" />
      </InlineRow>
    </TightStack>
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
    <Facts placement="page" aria-label="Requests by state">
      {REGISTER_STATES.map((state) => (
        <MetadataListItem key={state} label={EVIDENCE_REQUEST_STATE_LABELS[state]}>
          <Link href={hrefForViewSearch(registerSearch({ ...filters, state: [state] }))}
            aria-label={`${EVIDENCE_REQUEST_STATE_LABELS[state]}: ${requestCount(counts[state])}`}>
            {counts[state]}
          </Link>
        </MetadataListItem>
      ))}
    </Facts>
  );
}

/** A bulk dialog and the requests it was opened for: a refetch under it cannot change them. */
type BulkDialog = { kind: "reassign" | "due"; requests: RegisterRequest[] } | null;
type BulkInput = { assigneeMemberId: string; reason: string } | { dueOn: string; reason: string };

function failureMessage(failure: unknown) {
  if (failure instanceof ApiError && failure.code === "invalid_due_date") return "Choose today or a later UTC date.";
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
    <FilterBar
      count={(
        <Text type="supporting" color="secondary" aria-live="polite">
          {`${page.matching} of ${requestCount(page.counts.total)} · earliest due first`}
        </Text>
      )}
    >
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
    </FilterBar>
  );
}

const EMPTY_REQUESTS: RegisterRequest[] = [];

/** Evidence, Requests: every evidence request of the workspace with its state, owner and due date. */
export default function EvidenceRegister({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const route = parseRegisterRoute(search);
  const query = registerQuery(route).toString();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const register = useQuery({
    queryKey: evidenceRegisterKeys.page(access, query),
    queryFn: ({ signal }) => listEvidenceRegister(access, route, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });
  const failure = register.error;
  useEffect(() => {
    if (isAuthError(failure)) onAccessChange(failure);
  }, [failure, onAccessChange]);

  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [dialog, setDialog] = useState<BulkDialog>(null);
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

  const filters: RegisterFilters = { state: route.state, owner: route.owner, framework: route.framework, control: route.control };
  const page = register.data;
  const rows = page?.requests ?? EMPTY_REQUESTS;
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
      if (requestId.current?.key !== key) requestId.current = { key, id: createRequestId() };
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
    onError: (err) => {
      if (isAuthError(err)) {
        onAccessChange(err);
        return;
      }
      setError(failureMessage(err));
    },
  });

  function run(input: BulkInput) {
    if (targets.length === 0) return;
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    mutation.mutate({ input, requests: targets, signal: withRequestTimeout(controller.signal) });
  }

  function open(kind: "reassign" | "due") {
    if (chosen.length === 0) return;
    setError("");
    setDialog({ kind, requests: chosen });
  }

  const narrowColumns: TableColumn<RegisterRequest>[] = [
    { key: "request", header: "Request", renderCell: (request) => <NarrowRow request={request} /> },
  ];
  const columns: TableColumn<RegisterRequest>[] = [
    { key: "request", header: "Request", width: proportional(3), renderCell: (request) => <RequestTitle request={request} /> },
    { key: "owner", header: "Owner", width: proportional(2), renderCell: (request) => <Person person={request.assigneeActive ? request.assignee : null} /> },
    { key: "state", header: "State", width: proportional(2), renderCell: (request) => <EvidenceRequestStateText state={request.state} /> },
    { key: "dueOn", header: "Due date", width: proportional(2), renderCell: (request) => <DueText date={request.dueOn} state="none" /> },
    { key: "lastSubmittedAt", header: "Last submitted", width: proportional(2), renderCell: (request) => <LastSubmitted request={request} /> },
  ];

  const narrowed = Object.values(filters).some((values) => values.length > 0);
  const toolbar = selectionState.hasSelection && (
    <SelectionToolbarFrame>
      <TableSelectionToolbar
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
    </SelectionToolbarFrame>
  );

  // The register pages forward by cursor: the page before a later one is reached from the first page.
  const pageNumber = route.cursor ? 2 : 1;
  const nextAfter = page?.nextAfter ?? null;
  const onFirstPage = !route.cursor;
  const pagination = (route.cursor || nextAfter) ? (
    <Pagination variant="none" label="Evidence request pages" page={pageNumber} hasMore={nextAfter !== null}
      onChange={() => undefined}
      getPageHref={(target) => hrefForViewSearch(target < pageNumber || !nextAfter
        ? registerSearch(filters)
        : registerSearch(filters, nextAfter))} />
  ) : undefined;

  const notice = (register.isError || skipped.length > 0) ? (
    <ContentStack>
      {register.isError && (
        <Banner status="error" role="alert"
          title={page ? "The evidence requests could not be refreshed." : "The evidence requests could not be loaded."}
          description={page ? "Showing the last loaded list." : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void register.refetch()} />} />
      )}
      {skipped.length > 0 && (
        <Banner status="warning" title={`${requestCount(skipped.length)} left as they were`}
          description={skipped.map(({ prompt, reason }) => `${prompt ?? "A request"}: ${SKIP_REASONS[reason]}`).join(" ")}
          isDismissable onDismiss={() => setSkipped([])} />
      )}
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      <OverlayPresence value={dialog?.kind === "reassign" ? { subtitle, targets } : null}>
        {(active) => (
          <ReassignEvidenceRequestDialog access={access}
            request={{ controlTitle: active.subtitle, assigneeMemberId: active.targets[0]?.assigneeMemberId ?? "",
              assigneeMemberIds: active.targets.map((row) => (row.assigneeActive ? row.assigneeMemberId : "")) }}
            busy={mutation.isPending} error={error} onAuthFailure={onAccessChange}
            onCancel={() => setDialog(null)}
            onConfirm={run} />
        )}
      </OverlayPresence>
      <OverlayPresence value={dialog?.kind === "due" ? { subtitle, count: targets.length } : null}>
        {(active) => (
          <DueDateDialog subtitle={active.subtitle} count={active.count} busy={mutation.isPending} error={error}
            onCancel={() => setDialog(null)}
            onConfirm={run} />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="register"
      tabs={<EvidenceSections current="requests" hasDivider={false} />}
      notice={notice}
      facts={page ? <StateCounts page={page} filters={filters} /> : undefined}
      overlays={overlays}
    >
      {page ? (
        <ContentStack>
          <SelectionToolbarSlot
            filterBar={<Filters page={page} filters={filters} onFilter={(facet, values) => onNavigateSearch(registerSearch({ ...filters, [facet]: values }))} />}
            selectionToolbar={!narrow ? (toolbar || undefined) : undefined}
          />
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
            <RegisterTable
              kind="records"
              aria-label="Evidence requests"
              aria-busy={register.isFetching}
              data={rows}
              idKey={requestKey}
              columns={columns}
              narrowColumns={narrowColumns}
              plugins={plugins}
              pagination={pagination}
            />
          )}
          {narrow && toolbar}
          {rows.length === 0 && pagination}
        </ContentStack>
      ) : !register.isError && <PageSkeleton kind="register" label="Loading evidence requests" rows={3} />}
    </Page>
  );
}
