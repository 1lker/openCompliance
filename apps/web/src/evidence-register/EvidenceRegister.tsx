import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import {
  pixel,
  proportional,
  TableSelectionToolbar,
  useTableSelection,
  useTableSelectionState,
  type TableColumn,
} from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ControlEvidenceSubmission from "../controls/ControlEvidenceSubmission";
import {
  awaitsSubmission,
  evidenceRequestKeys,
  readEvidenceRequest,
  submissionIds,
  submitEvidenceRequest,
  type EvidenceChoice,
  type EvidenceRequest,
  type SubmissionIds,
} from "../controls/evidenceRequestTransport";
import ReassignEvidenceRequestDialog from "../controls/ReassignEvidenceRequestDialog";
import { submissionFailure } from "../controls/RequestSubmissionDrawer";
import { ControlScopeError } from "../controls/transport";
import { EvidenceSections } from "../evidence-documents/EvidenceSections";
import { hrefForViewSearch } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { SEARCH_DEBOUNCE_MS } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  FilterBar,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  RegisterTable,
  RowHoverActions,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
  TightStack,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { NO_OWNER_LABEL, Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { EVIDENCE_REQUEST_STATE_LABELS, EvidenceRequestStateText } from "../ui/status/EvidenceRequestStateText";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import CreateRegisterRequestDrawer from "./CreateRegisterRequestDrawer";
import DueDateDialog from "./DueDateDialog";
import EvidenceRequestPeek from "./EvidenceRequestPeek";
import {
  capRegisterSearch,
  EMPTY_REGISTER_FILTERS,
  hasActiveRegisterFilters,
  NO_OWNER,
  parseRegisterRoute,
  REGISTER_STATES,
  registerQuery,
  registerSearch,
  type RegisterFilters,
  type RegisterPeekTarget,
  type RegisterState,
} from "./route";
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
type MenuItem = NonNullable<MoreMenuProps["items"]>[number];
type FacetKey = "state" | "owner" | "framework" | "control";

function requestCount(count: number) {
  return `${count} ${count === 1 ? "request" : "requests"}`;
}

/** Groups mapped framework requirements by pack so the framework name shows once per pack instead of on every code. */
function groupRequirements(requirements: RegisterRequest["requirements"]): string[] {
  const grouped: Array<{ packId: string; framework: string; identifiers: string[] }> = [];
  for (const requirement of requirements) {
    const existing = grouped.find((entry) => entry.packId === requirement.packId);
    if (existing) existing.identifiers.push(requirement.identifier);
    else grouped.push({ packId: requirement.packId, framework: requirement.framework, identifiers: [requirement.identifier] });
  }
  return grouped.map((entry) => `${entry.framework} ${entry.identifiers.join(", ")}`);
}

/**
 * The request's prompt (opens in-place peek), then one supporting line: its control and grouped
 * framework requirements (plus owner and last submitted below 640 px where those columns collapse).
 */
function RequestTitle({
  request,
  peekHref,
  selected,
  onOpenPeek,
  narrow = false,
}: {
  request: RegisterRequest;
  peekHref: string;
  selected: boolean;
  onOpenPeek: () => void;
  narrow?: boolean;
}) {
  const requirements = groupRequirements(request.requirements);
  const owner = narrow ? [request.assigneeActive ? personName(request.assignee) : NO_OWNER_LABEL] : [];
  return (
    <ItemLines
      lead={(
        <Link
          href={peekHref}
          hasUnderline={false}
          aria-current={selected ? "true" : undefined}
          onClick={(event) => {
            if (!isPlainLinkClick(event)) return;
            event.preventDefault();
            onOpenPeek();
          }}
        >
          {request.prompt}
        </Link>
      )}
      supporting={(
        <InlineFacts
          items={[
            request.controlTitle,
            ...requirements,
            ...owner,
            narrow && request.lastSubmittedAt ? <>Submitted <DateText value={request.lastSubmittedAt} /></> : null,
          ]}
        />
      )}
    />
  );
}

function StateCell({ request }: { request: RegisterRequest }) {
  return (
    <TightStack>
      <EvidenceRequestStateText state={request.state} />
      {request.lastSubmittedAt && (
        <Text type="supporting" color="secondary">
          Submitted <DateText value={request.lastSubmittedAt} />
        </Text>
      )}
    </TightStack>
  );
}

/** Below 640 px a row has three layers (DESIGN.md 4.3): title + row menu, supporting line, then state & due date. */
function NarrowRow({
  request,
  peekHref,
  selected,
  onOpenPeek,
  menuItems,
}: {
  request: RegisterRequest;
  peekHref: string;
  selected: boolean;
  onOpenPeek: () => void;
  menuItems: MenuItem[];
}) {
  const requirements = groupRequirements(request.requirements);
  const owner = request.assigneeActive ? personName(request.assignee) : NO_OWNER_LABEL;
  return (
    <ItemLines>
      <InlineRow justify="between" vAlign="start" wrap="nowrap" fill="start">
        <Link
          href={peekHref}
          hasUnderline={false}
          aria-current={selected ? "true" : undefined}
          onClick={(event) => {
            if (!isPlainLinkClick(event)) return;
            event.preventDefault();
            onOpenPeek();
          }}
        >
          {request.prompt}
        </Link>
        {menuItems.length > 0 && (
          <MoreMenu label={`More actions for ${request.prompt}`} alignment="end" items={menuItems} />
        )}
      </InlineRow>
      <InlineFacts
        items={[
          request.controlTitle,
          ...requirements,
          owner,
          request.lastSubmittedAt ? <>Submitted <DateText value={request.lastSubmittedAt} /></> : null,
        ]}
      />
      <InlineRow>
        <EvidenceRequestStateText state={request.state} />
        <DueText date={request.dueOn} state="none" prefix="Due" />
      </InlineRow>
    </ItemLines>
  );
}

/**
 * Compact inline state filter strip: non-zero states filter in quiet primary ink with underline on
 * hover/focus only, the active state toggles off, and zeros render as muted text.
 */
function StateCounts({
  page,
  filters,
  onSelectState,
}: {
  page: RegisterPage;
  filters: RegisterFilters;
  onSelectState: (next: RegisterState[]) => void;
}) {
  const counts: Record<RegisterState, number> = {
    overdue: page.counts.overdue,
    stale: page.counts.stale,
    due_soon: page.counts.dueSoon,
    never_provided: page.counts.neverProvided,
    collected: page.counts.collected,
  };
  return (
    <InlineRow role="group" aria-label="Requests by state">
      <InlineFacts tone="body" separator="space">
        {REGISTER_STATES.map((state) => {
          const label = EVIDENCE_REQUEST_STATE_LABELS[state];
          const count = counts[state];
          const active = filters.state.length === 1 && filters.state[0] === state;
          const nextStates: RegisterState[] = active ? [] : [state];
          return (
            <InlineFact key={state}>
              {count > 0 || active ? (
                <Link
                  href={hrefForViewSearch(registerSearch({ ...filters, state: nextStates }))}
                  aria-label={`${label}: ${requestCount(count)}`}
                  aria-current={active ? "true" : undefined}
                  hasUnderline={false}
                  color="primary"
                  weight={active ? "semibold" : undefined}
                  onClick={(event) => {
                    if (!isPlainLinkClick(event)) return;
                    event.preventDefault();
                    onSelectState(nextStates);
                  }}
                >
                  {label} <Text as="span" color="inherit" hasTabularNumbers weight={active ? "semibold" : undefined}>{count}</Text>
                </Link>
              ) : (
                <Text as="span" color="secondary" hasTabularNumbers>
                  {label} {count}
                </Text>
              )}
            </InlineFact>
          );
        })}
      </InlineFacts>
    </InlineRow>
  );
}

/** A bulk or single-row dialog and the requests it was opened for: a refetch under it cannot change them. */
type BulkDialog = { kind: "reassign" | "due"; requests: RegisterRequest[] } | null;
type BulkInput = { assigneeMemberId: string; reason: string } | { dueOn: string; reason: string };

function failureMessage(failure: unknown) {
  if (failure instanceof ApiError && failure.code === "invalid_due_date") return "Choose today or a later UTC date.";
  if (failure instanceof ApiError && failure.status === 422) return "That member may not be asked for evidence.";
  return "The change could not be saved. Nothing was changed; try again.";
}

/** The filter row (DESIGN.md 4.3, R4): search plus ghost `MultiSelector` facets, collapsing secondary facets on narrow viewports. */
function Filters({
  page,
  filters,
  searchDraft,
  narrow,
  onSearchChange,
  onFilter,
}: {
  page: RegisterPage;
  filters: RegisterFilters;
  searchDraft: string;
  narrow: boolean;
  onSearchChange: (value: string) => void;
  onFilter: (facet: FacetKey, values: string[]) => void;
}) {
  const narrowed = hasActiveRegisterFilters(filters);
  const countText = narrowed
    ? `${page.matching} of ${requestCount(page.counts.total)}`
    : requestCount(page.matching);
  const activeFacetCount = (filters.state.length > 0 ? 1 : 0)
    + (filters.owner.length > 0 ? 1 : 0)
    + (filters.framework.length > 0 ? 1 : 0)
    + (filters.control.length > 0 ? 1 : 0);
  const facetControls = (
    <>
      <MultiSelector label="State" isLabelHidden placeholder="All states" hasClear value={filters.state}
        options={REGISTER_STATES.map((state) => ({ value: state, label: EVIDENCE_REQUEST_STATE_LABELS[state] }))}
        onChange={(values) => onFilter("state", values)} />
      <MultiSelector label="Owner" isLabelHidden placeholder="All owners" hasClear value={filters.owner}
        options={[{ value: NO_OWNER, label: NO_OWNER_LABEL },
          ...page.owners.map((owner) => ({ value: owner.id, label: personName(owner) }))
            .sort((left, right) => left.label.localeCompare(right.label))]}
        onChange={(values) => onFilter("owner", values)} />
      <MultiSelector label="Framework" isLabelHidden placeholder="All frameworks" hasClear value={filters.framework}
        options={page.frameworks.map((framework) => ({ value: framework.id, label: framework.label }))}
        onChange={(values) => onFilter("framework", values)} />
      <MultiSelector label="Control" isLabelHidden placeholder="All controls" hasClear value={filters.control}
        options={page.controls.map((control) => ({ value: control.id, label: control.label }))}
        onChange={(values) => onFilter("control", values)} />
    </>
  );
  return (
    <FilterBar
      count={(
        <Text type="supporting" color="secondary" aria-live="polite" hasTabularNumbers>
          {countText}
        </Text>
      )}
    >
      <TextInput
        label="Search requests"
        isLabelHidden
        type="search"
        enterKeyHint="search"
        startIcon="search"
        placeholder="Search requests"
        hasClear
        value={searchDraft}
        onChange={onSearchChange}
      />
      {narrow ? (
        <Collapsible
          defaultIsOpen={false}
          trigger={(
            <Text as="span" type="label">
              {activeFacetCount > 0 ? `Filters (${activeFacetCount})` : "Filters"}
            </Text>
          )}
        >
          <FilterBar>
            {facetControls}
          </FilterBar>
        </Collapsible>
      ) : facetControls}
    </FilterBar>
  );
}

const EMPTY_REQUESTS: RegisterRequest[] = [];

/** Evidence, Requests: every evidence request of the workspace with its state, owner and due date. */
export default function EvidenceRegister({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const isAutoHeight = useIsAutoHeightViewport();
  const route = useMemo(() => parseRegisterRoute(search), [search]);
  const filters: RegisterFilters = useMemo(
    () => ({ q: route.q, state: route.state, owner: route.owner, framework: route.framework, control: route.control }),
    [route.control, route.framework, route.owner, route.q, route.state],
  );
  const query = registerQuery(route).toString();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const canManage = meets(access, MANAGE_CONTROL_REQUIRES);

  const register = useQuery({
    queryKey: evidenceRegisterKeys.page(access, query),
    queryFn: ({ signal }) => listEvidenceRegister(access, route, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
  });

  const [searchDraft, setSearchDraft] = useState(route.q);
  const [syncedRouteQ, setSyncedRouteQ] = useState(route.q);
  if (syncedRouteQ !== route.q) {
    setSyncedRouteQ(route.q);
    setSearchDraft(route.q);
  }
  useEffect(() => {
    const trimmed = capRegisterSearch(searchDraft).trim();
    if (trimmed === route.q) return undefined;
    const timer = window.setTimeout(() => {
      onNavigateSearch(registerSearch({ ...filters, q: trimmed }), { replace: true, settled: true });
    }, SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [filters, onNavigateSearch, route.q, searchDraft]);

  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [dialog, setDialog] = useState<BulkDialog>(null);
  const [creating, setCreating] = useState(false);
  const [submittingRequest, setSubmittingRequest] = useState<EvidenceRequest | null>(null);
  const [submitBusy, setSubmitBusy] = useState(false);
  const [submitError, setSubmitError] = useState("");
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
  const rowSubmitInflight = useRef<AbortController | null>(null);
  const rowSubmissionKeys = useRef<SubmissionIds | undefined>(undefined);
  useEffect(() => () => {
    inflight.current?.abort();
    rowSubmitInflight.current?.abort();
  }, []);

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

  const peekKey = route.peek ? requestKey(route.peek) : null;
  const peekIndex = peekKey ? rows.findIndex((row) => requestKey(row) === peekKey) : -1;
  const peekSummary = peekIndex >= 0 ? rows[peekIndex] : undefined;
  const previousRow = peekIndex > 0 ? rows[peekIndex - 1] : undefined;
  const nextRow = peekIndex >= 0 && peekIndex < rows.length - 1 ? rows[peekIndex + 1] : undefined;

  const openPeek = (target: RegisterPeekTarget, options?: NavigateSearchOptions) => {
    onNavigateSearch(registerSearch(filters, route.cursor, target), { settled: true, ...options });
  };
  const closePeek = () => {
    onNavigateSearch(registerSearch(filters, route.cursor), { unwindPeek: true, settled: true });
  };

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
      for (const target of requests) {
        void queryClient.invalidateQueries({ queryKey: evidenceRequestKeys.detail(access, target.controlId, target.id) });
      }
    },
    onError: (err) => {
      if (isAuthError(err)) return;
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

  function openForRequests(kind: "reassign" | "due", requests: RegisterRequest[]) {
    if (requests.length === 0) return;
    setError("");
    setDialog({ kind, requests });
  }

  function openRowSubmit(row: RegisterRequest) {
    if (rowSubmitInflight.current) return;
    const controller = new AbortController();
    rowSubmitInflight.current = controller;
    setSubmitError("");
    toast.clearFailures();
    void readEvidenceRequest(access, row.controlId, row.id, withRequestTimeout(controller.signal)).then(
      (loaded) => {
        if (controller.signal.aborted) return;
        if (!awaitsSubmission(loaded) || !loaded.assigneeActive || loaded.assigneeMemberId !== access.memberId) {
          toast.failed("This request no longer waits for your submission.");
          void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
          void queryClient.invalidateQueries({ queryKey: evidenceRequestKeys.detail(access, row.controlId, row.id) });
          return;
        }
        setSubmittingRequest(loaded);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
        else if (failure instanceof ControlScopeError) onAccessChange();
        else toast.failed("Could not open the evidence request. Try again.");
      },
    ).finally(() => {
      if (rowSubmitInflight.current === controller) rowSubmitInflight.current = null;
    });
  }

  function saveRowSubmission(current: EvidenceRequest, choice: EvidenceChoice) {
    if (rowSubmitInflight.current) return;
    const ids = submissionIds(rowSubmissionKeys.current, current, choice);
    rowSubmissionKeys.current = ids;
    const controller = new AbortController();
    rowSubmitInflight.current = controller;
    setSubmitBusy(true);
    setSubmitError("");
    void submitEvidenceRequest(access, current, choice, ids, withRequestTimeout(controller.signal)).then(
      (saved) => {
        if (controller.signal.aborted) return;
        rowSubmissionKeys.current = undefined;
        setSubmittingRequest(null);
        toast.done("Evidence submitted.");
        queryClient.setQueryData(evidenceRequestKeys.detail(access, current.controlId, current.id), saved);
        void queryClient.invalidateQueries({ queryKey: evidenceRequestKeys.detail(access, current.controlId, current.id) });
        void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (code === "evidence_request_assignee_required" || code === "evidence_request_already_submitted") {
          setSubmittingRequest(null);
          toast.failed(code === "evidence_request_already_submitted"
            ? "Evidence is already submitted."
            : "Only the assigned member can submit evidence.");
          void queryClient.invalidateQueries({ queryKey: evidenceRequestKeys.detail(access, current.controlId, current.id) });
          void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
        } else if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          setSubmittingRequest(null);
          onAccessChange(failure);
        } else if (failure instanceof ControlScopeError) {
          setSubmittingRequest(null);
          onAccessChange();
        } else if (code === "evidence_date_after_upload" || code === "evidence_date_outside_period") {
          setSubmitError(submissionFailure(code));
        } else if (code === "request_id_reused") {
          rowSubmissionKeys.current = undefined;
          setSubmitError("This request conflicts with a saved operation. Review the details before retrying.");
        } else {
          setSubmitError("Could not submit evidence. Try again.");
        }
      },
    ).finally(() => {
      if (rowSubmitInflight.current === controller) rowSubmitInflight.current = null;
      if (!controller.signal.aborted) setSubmitBusy(false);
    });
  }

  function rowMenuItems(request: RegisterRequest): MenuItem[] {
    if (!request.awaitingSubmission) return [];
    const items: MenuItem[] = [];
    if (request.assigneeActive && request.assigneeMemberId === access.memberId) {
      items.push({ label: "Submit evidence", onClick: () => openRowSubmit(request) });
    }
    if (canManage) {
      items.push({ label: "Reassign", onClick: () => openForRequests("reassign", [request]) });
      items.push({ label: "Change due date", onClick: () => openForRequests("due", [request]) });
    }
    return items;
  }

  const narrowColumns: TableColumn<RegisterRequest>[] = [
    {
      key: "request",
      header: "Request",
      renderCell: (request) => {
        const target = { controlId: request.controlId, id: request.id };
        return (
          <NarrowRow
            request={request}
            peekHref={hrefForViewSearch(registerSearch(filters, route.cursor, target))}
            selected={peekKey === requestKey(request)}
            onOpenPeek={() => openPeek(target)}
            menuItems={rowMenuItems(request)}
          />
        );
      },
    },
  ];
  const columns: TableColumn<RegisterRequest>[] = [
    {
      key: "request",
      header: "Request",
      width: proportional(3.2, { minWidth: 0 }),
      renderCell: (request) => {
        const target = { controlId: request.controlId, id: request.id };
        return (
          <RequestTitle
            request={request}
            peekHref={hrefForViewSearch(registerSearch(filters, route.cursor, target))}
            selected={peekKey === requestKey(request)}
            onOpenPeek={() => openPeek(target)}
          />
        );
      },
    },
    {
      key: "owner",
      header: "Owner",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (request) => <Person person={request.assigneeActive ? request.assignee : null} />,
    },
    {
      key: "state",
      header: "State",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (request) => <StateCell request={request} />,
    },
    {
      key: "dueOn",
      header: "Due date",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (request) => <DueText date={request.dueOn} state="none" />,
    },
    {
      key: "actions",
      header: <VisuallyHidden>Actions</VisuallyHidden>,
      width: pixel(56),
      align: "end",
      renderCell: (request) => {
        const items = rowMenuItems(request);
        return items.length > 0 ? (
          <RowHoverActions>
            <MoreMenu label={`More actions for ${request.prompt}`} alignment="end" items={items} />
          </RowHoverActions>
        ) : null;
      },
    },
  ];

  const narrowed = hasActiveRegisterFilters(filters);
  const toolbar = selectionState.hasSelection && (
    <SelectionToolbarFrame>
      <TableSelectionToolbar
        selection={selectionState}
        label="Selected requests"
        clearLabel="Unselect all"
        renderSelectionLabel={(count) => `${count} selected`}
        startContent={narrow ? (
          <>
            <Button label="Reassign" variant="secondary" onClick={() => openForRequests("reassign", chosen)} />
            <MoreMenu label="More actions for the selected requests"
              items={[{ label: "Change due date", onClick: () => openForRequests("due", chosen) }]} />
          </>
        ) : (
          <>
            <Button label="Reassign" variant="secondary" onClick={() => openForRequests("reassign", chosen)} />
            <Button label="Change due date" variant="secondary" onClick={() => openForRequests("due", chosen)} />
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
        <PageFailure
          kind={page ? "refresh" : "load"}
          announcement="alert"
          title={page ? "The evidence requests could not be refreshed." : "The evidence requests could not be loaded."}
          description={page ? "Showing the last loaded list." : undefined}
          onRetry={() => void register.refetch()}
        />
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
      <EvidenceRequestPeek
        access={access}
        target={route.peek}
        summary={peekSummary}
        isOpen={route.peek !== null && !creating && !submittingRequest}
        onClose={closePeek}
        onSelectRequest={(next) => openPeek(next, { replace: true })}
        onPrevious={previousRow ? () => openPeek({ controlId: previousRow.controlId, id: previousRow.id }, { replace: true }) : undefined}
        onNext={nextRow ? () => openPeek({ controlId: nextRow.controlId, id: nextRow.id }, { replace: true }) : undefined}
        hasNavigation={peekIndex >= 0 && rows.length > 1}
        onMutated={() => void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) })}
        onAccessChange={onAccessChange}
      />
      <OverlayPresence value={creating}>
        <CreateRegisterRequestDrawer
          access={access}
          onClose={() => setCreating(false)}
          onCreated={(saved) => {
            setCreating(false);
            queryClient.setQueryData(evidenceRequestKeys.detail(access, saved.controlId, saved.id), saved);
            void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
            openPeek({ controlId: saved.controlId, id: saved.id });
          }}
          onAuthFailure={onAccessChange}
        />
      </OverlayPresence>
      <OverlayPresence value={submittingRequest}>
        {(active) => (
          <ControlEvidenceSubmission
            access={access}
            request={active}
            busy={submitBusy}
            error={submitError}
            onCancel={() => { if (!rowSubmitInflight.current) setSubmittingRequest(null); }}
            onConfirm={(choice) => saveRowSubmission(active, choice)}
            onScopeError={(failure) => {
              setSubmittingRequest(null);
              if (failure instanceof ApiError) onAccessChange(failure);
              else onAccessChange();
            }}
          />
        )}
      </OverlayPresence>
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
      primaryAction={canManage ? <Button label="Request evidence" variant="primary" onClick={() => setCreating(true)} /> : undefined}
      notice={notice}
      overlays={overlays}
    >
      {page ? (
        <ContentStack>
          <StateCounts
            page={page}
            filters={filters}
            onSelectState={(state) => onNavigateSearch(registerSearch({ ...filters, state }), { settled: true })}
          />
          <SelectionToolbarSlot
            filterBar={(
              <Filters
                page={page}
                filters={filters}
                searchDraft={searchDraft}
                narrow={narrow}
                onSearchChange={(value) => setSearchDraft(capRegisterSearch(value))}
                onFilter={(facet, values) => onNavigateSearch(registerSearch({ ...filters, [facet]: values }), { settled: true })}
              />
            )}
            selectionToolbar={!isAutoHeight ? (toolbar || undefined) : undefined}
          />
          {rows.length === 0 ? (
            !onFirstPage && page.matching > 0 ? (
              <EmptyState isCompact title="No requests on this page" headingLevel={2}
                description="The requests changed since this page was read; they start again on the first page."
                actions={<Link href={hrefForViewSearch(registerSearch(filters))}>Go to the first page</Link>} />
            ) : narrowed ? (
              <EmptyState isCompact title="No requests match" description="Change or clear the search and filters to see more requests." headingLevel={2}
                actions={<Button label="Clear filters" variant="secondary"
                  onClick={() => onNavigateSearch(registerSearch(EMPTY_REGISTER_FILTERS), { settled: true })} />} />
            ) : (
              <EmptyState isCompact title="No evidence requests yet" headingLevel={2}
                description="Ask an operator or participant to provide evidence for a control with a due date."
                actions={canManage ? <Button label="Request evidence" variant="secondary" onClick={() => setCreating(true)} /> : undefined} />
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
          {isAutoHeight && toolbar}
          {rows.length === 0 && pagination}
        </ContentStack>
      ) : !register.isError && <PageSkeleton kind="register" label="Loading evidence requests" rows={3} />}
    </Page>
  );
}
