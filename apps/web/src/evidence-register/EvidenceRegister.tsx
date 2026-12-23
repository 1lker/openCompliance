import { evidenceText, evidenceCount } from "../evidence/messages";
import { formatNumber } from "../i18n";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { RegisterRowMenu } from "../ui/layout/RegisterRowMenu";
import { Calendar, Upload, UserRound } from "lucide-react";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import {
  proportional,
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
import { useCommentCounts } from "../comments/queries";
import { commentColumn } from "../comments/CommentCount";
import { type CommentCounts, commentFact } from "../comments/transport";
import ControlEvidenceSubmission from "../controls/ControlEvidenceSubmission";
import {
  awaitsSubmission,
  closedRequestMessage,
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
import { isOutcomeStillUnknown, isOutcomeUnknown } from "../data/queryClient";
import { EvidenceSections } from "../evidence-documents/EvidenceSections";
import { hrefForViewSearch } from "../routes/paths";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE, SEARCH_DEBOUNCE_MS } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { translate as filterText } from "../i18n/controlsFrameworks";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  FilterBar,
  FilterFooter,
  InlineFacts,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
  TightStack,
  NarrowFilters,
} from "../ui/layout";
import { CodeTags, LateFact, PersonCell } from "../ui/layout/RowFacts";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { noOwnerLabel, PersonFact } from "../ui/Person";
import { personName } from "../ui/personName";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { EVIDENCE_REQUEST_STATE_LABELS, EvidenceRequestStateText } from "../ui/status/EvidenceRequestStateText";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import CreateRegisterRequestDrawer from "./CreateRegisterRequestDrawer";
import DueDateDialog from "./DueDateDialog";
import EvidenceRequestPeek from "./EvidenceRequestPeek";
import { evidenceRegisterKeys } from "./queries";
import { groupRequirements, shortRequirements } from "./requirements";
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
  type BulkTarget,
  type EvidenceRegister as RegisterPage,
  type RegisterRequest,
  type RequestKey,
  type RunCursor,
} from "./transport";
import { EmptyState, Pager } from "../ui/states";
import { ActionLink } from "../ui/layout/ActionLink";

const SKIP_REASONS = {
  get not_open() { return evidenceText("evidence.itNoLongerWaitsForEvidence"); },
  get unchanged() { return evidenceText("evidence.itAlreadyHadThatValue"); },
} as const;

/** A request a bulk action left as it was, named as the register showed it when the action ran. */
type Skipped = BulkOutcome["skipped"][number] & { prompt: string | undefined };
type MenuItem = NonNullable<MoreMenuProps["items"]>[number];
type FacetKey = "state" | "owner" | "framework" | "control";

function requestCount(count: number) {
  return evidenceCount("requests", count);
}

/**
 * Where the latest submission stands with the reviewer; null before the first one, and for a returned one nobody has to
 * send again because other evidence covers the request.
 */
function reviewStage(request: RegisterRequest) {
  if (!request.lastSubmittedAt || (request.lastDecision === "returned" && !request.awaitingSubmission)) return null;
  switch (request.lastDecision) {
    case null: return <LifecycleText key="review" kind="evidence_request" state="awaiting_review" size="supporting" />;
    case "returned":
    case "rejected": return <LifecycleText key="review" kind="evidence_request" state={request.lastDecision} size="supporting" />;
    default: return <DispositionText key="review" disposition={request.lastDecision} size="supporting" />;
  }
}

/** The row's muted line: control, owner, and the requirement codes short (the peek lists them in full). */
function requestMetaItems(request: RegisterRequest, commentCounts: CommentCounts | undefined) {
  return [
    request.controlTitle,
    <PersonFact key="owner" person={request.assigneeActive ? request.assignee : null} open={request.state !== "collected"} />,
    shortRequirements(request.requirements),
    commentFact(commentCounts),
  ];
}

/** The same facts in full, shown on hover over the truncated line. */
function requestMetaTitle(request: RegisterRequest, commentCounts: CommentCounts | undefined) {
  const threads = commentFact(commentCounts);
  return [
    request.controlTitle,
    request.assigneeActive ? personName(request.assignee) : noOwnerLabel(),
    ...groupRequirements(request.requirements),
    ...(threads ? [threads] : []),
  ].join(", ");
}

/**
 * The request's dates at the end of its muted line, under the state: the due date, after the last submission when
 * there is one. The due date takes the late ink while the request is overdue (waiting for a submission past it).
 */
function DueFact({ request, underHeader = false }: {
  request: RegisterRequest;
  /** True in the Due column, whose name already says "Due": the word stays for a screen reader only. */
  underHeader?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const due = request.lastSubmittedAt
    ? <>{t("evidence.dueLower")} <DateText value={request.dueOn} /></>
    : <>{underHeader ? <VisuallyHidden>{t("evidence.due")}</VisuallyHidden> : t("evidence.due")} <DateText value={request.dueOn} /></>;
  const dueText = request.state === "overdue" ? <LateFact>{due}</LateFact> : due;
  return request.lastSubmittedAt
    ? <>{t("evidence.submitted")} <DateText value={request.lastSubmittedAt} />, {dueText}</>
    : dueText;
}

/**
 * A bulk or single-row dialog and the requests it was opened for: a refetch under it cannot change them. With `matching`
 * it acts on every request the filters match that waits for a submission, on every page, and `requests` is empty.
 */
type BulkDialog = {
  kind: "reassign" | "due";
  requests: RegisterRequest[];
  matching?: { filters: RegisterFilters; count: number };
} | null;
type BulkInput = { assigneeMemberId: string; reason: string } | { dueOn: string; reason: string };
type BulkResult = Pick<BulkOutcome, "updated" | "skipped">;

/**
 * How far an action over every matching request got. It runs a page per call, each under its own request ID: `expected`
 * is how many matching requests after `cursor` the next call acts on, and the run ends when none remain.
 */
type MatchingRun = BulkResult & { total: number; expected: number; cursor: RunCursor | null };

function startRun(total: number): MatchingRun {
  return { total, expected: total, cursor: null, updated: [], skipped: [] };
}

/**
 * Whether sending the same call again can succeed. A refusal (4xx) answers the same until something else changes: the
 * matching requests, the assignee's role, or the date against today in UTC. A run it stops ends there.
 */
function retryable(failure: unknown) {
  return isOutcomeUnknown(failure) || (failure instanceof ApiError && failure.status >= 500);
}

/** The change a dialog asks for, whatever the order of its rows, the count or the step a run of it has reached. */
function changeKey(input: BulkInput, requests: readonly RegisterRequest[], matching?: RegisterFilters) {
  return JSON.stringify([input, matching ?? requests.map(requestKey).sort()]);
}

function failureMessage(failure: unknown, unconfirmed: boolean, input: BulkInput, run: MatchingRun | null) {
  const left = run && run.skipped.length > 0 ? evidenceText("evidence.andLeftAsTheyWere", { value: formatNumber(run.skipped.length) }) : "";
  const done = run && run.expected < run.total
    ? evidenceText("assigneeMemberId" in input ? "evidence.updatedAssignee" : "evidence.updatedDue", {
      count: run.updated.length, amount: formatNumber(run.updated.length), requests: requestCount(run.total), left,
    })
    : null;
  const code = apiErrorCode(failure);
  // A refusal that sending the same call again cannot clear keeps how far the run got, and offers no Continue.
  const reason = retryable(failure) ? null
    : code === "invalid_due_date" ? evidenceText("evidence.chooseTodayOrALaterUTCDate")
      : failure instanceof ApiError && failure.status === 422 ? evidenceText("evidence.thatMemberMayNotBeAskedFor")
        : null;
  if (unconfirmed && !reason) {
    return done
      ? evidenceText("evidence.theAnswerToTheLastStepDid", { done })
      : evidenceText("evidence.theAnswerDidNotArriveSoThe");
  }
  if (code === "evidence_requests_changed") {
    return done
      ? evidenceText("evidence.beforeTheMatchingRequestsChangedTryAgain", { done })
      : evidenceText("evidence.theMatchingRequestsChangedSinceTheList");
  }
  if (!done) return reason ?? evidenceText("evidence.theChangeCouldNotBeSavedNothing");
  if (retryable(failure)) return evidenceText("evidence.beforeThisStoppedContinueToActOn", { done });
  return evidenceText("evidence.beforeThisStopped", { done, second: reason ?? evidenceText("evidence.tryMatching") });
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
  const { t } = useTranslation("evidence-connectors");
  const narrowed = hasActiveRegisterFilters(filters);
  // A framework shipped in parts (SOC 2) is one option standing for every part's pack.
  const frameworkOptions: { value: string; label: string; ids: string[] }[] = [];
  for (const framework of page.frameworks) {
    const listed = frameworkOptions.find((option) => option.value === framework.group.key);
    if (listed) listed.ids.push(framework.id);
    else frameworkOptions.push({ value: framework.group.key, label: framework.group.name, ids: [framework.id] });
  }
  const countText = narrowed
    ? t("evidence.matchingRequests", { matching: formatNumber(page.matching, { useGrouping: false }), second: requestCount(page.counts.total) })
    : requestCount(page.matching);
  const activeFacetCount = (filters.state.length > 0 ? 1 : 0)
    + (filters.owner.length > 0 ? 1 : 0)
    + (filters.framework.length > 0 ? 1 : 0)
    + (filters.control.length > 0 ? 1 : 0);
  const stateCounts: Record<RegisterState, number> = {
    overdue: page.counts.overdue,
    stale: page.counts.stale,
    due_soon: page.counts.dueSoon,
    never_provided: page.counts.neverProvided,
    collected: page.counts.collected,
  };
  const facetControls = (
    <>
      <MultiSelector label={t("evidence.state")} isLabelHidden placeholder={t("evidence.allStates")} hasClear value={filters.state}
        formatValue={(items) => (
          items.length === 1
            ? (EVIDENCE_REQUEST_STATE_LABELS[items[0]!.value as RegisterState] ?? items[0]!.label)
            : t("evidence.selected", { value: formatNumber(items.length) })
        )}
        options={REGISTER_STATES.map((state) => ({
          value: state,
          label: t("evidence.stateTotal", { state: EVIDENCE_REQUEST_STATE_LABELS[state], total: formatNumber(stateCounts[state]) }),
        }))}
        onChange={(values) => onFilter("state", values)} />
      <MultiSelector label={t("evidence.owner")} isLabelHidden placeholder={t("evidence.allOwners")} hasClear value={filters.owner}
        options={[{ value: NO_OWNER, label: noOwnerLabel() },
          ...page.owners.map((owner) => ({ value: owner.id, label: personName(owner) }))
            .sort((left, right) => left.label.localeCompare(right.label))]}
        onChange={(values) => onFilter("owner", values)} />
      <MultiSelector label={t("evidence.framework")} isLabelHidden placeholder={t("evidence.allFrameworks")} hasClear
        value={frameworkOptions.filter((option) => option.ids.some((id) => filters.framework.includes(id))).map((option) => option.value)}
        options={frameworkOptions.map(({ value, label }) => ({ value, label }))}
        onChange={(values) => onFilter("framework", frameworkOptions
          .filter((option) => values.includes(option.value)).flatMap((option) => option.ids))} />
      <MultiSelector label={t("evidence.control")} isLabelHidden placeholder={t("evidence.allControls")} hasClear value={filters.control}
        options={page.controls.map((control) => ({ value: control.id, label: control.label }))}
        onChange={(values) => onFilter("control", values)} />
    </>
  );
  return (
    <FilterBar committedSearch={filters.q} label={t("evidence.filterEvidenceRequests")} count={countText}>
      <TextInput
        label={t("evidence.searchRequests")}
        isLabelHidden
        type="search"
        enterKeyHint="search"
        startIcon="search"
        placeholder={narrow ? filterText("filterSearch") : t("evidence.searchRequests")}
        hasClear
        value={searchDraft}
        onChange={onSearchChange}
      />
      {narrow ? (
        <NarrowFilters activeCount={activeFacetCount}>
{facetControls}
</NarrowFilters>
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
  const { t } = useTranslation("evidence-connectors");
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
  const commentCounts = useCommentCounts(access, "evidence_request").data;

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
  // Every request the filters match that waits for a submission, on every page, not only the rows ticked here.
  const [allMatching, setAllMatching] = useState(false);
  const [dialog, setDialog] = useState<BulkDialog>(null);
  const [creating, setCreating] = useState(false);
  const [submittingRequest, setSubmittingRequest] = useState<EvidenceRequest | null>(null);
  const [submitBusy, setSubmitBusy] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [error, setError] = useState("");
  const [run, setRun] = useState<MatchingRun | null>(null);
  const [skipped, setSkipped] = useState<Skipped[]>([]);
  // A new filter or page starts with nothing selected and no earlier result, without remounting the filter row.
  const [shownQuery, setShownQuery] = useState(query);
  if (shownQuery !== query) {
    setShownQuery(query);
    setSelectedKeys(new Set());
    setAllMatching(false);
    setSkipped([]);
    setDialog(null);
  }
  const requestId = useRef<{ key: string; id: string } | null>(null);
  // The run's progress as its calls answer, for the failure message of the call that stops it.
  const runProgress = useRef<MatchingRun | null>(null);
  // The calls that lost their answer, by request ID: the change of each may have been saved, until that call or its whole
  // change succeeds, or that call is refused. They outlive the dialog, so the same change tried from a dialog opened
  // again is still unconfirmed.
  const lostCalls = useRef(new Map<string, { change: string; thisDialog: boolean }>());
  const isUnconfirmed = (change: string) =>
    [...lostCalls.current.values()].some((lost) => lost.thisDialog || lost.change === change);
  const leaveLostCalls = () => {
    for (const lost of lostCalls.current.values()) lost.thisDialog = false;
  };
  const inflight = useRef<AbortController | null>(null);
  const rowSubmitInflight = useRef<AbortController | null>(null);
  const rowSubmissionKeys = useRef<SubmissionIds | undefined>(undefined);
  // Leaving the screen, or a new filter or page (browser Back included), stops a bulk action: the call in flight is
  // abandoned and no later call of its run is sent. Its error handler reads the register again.
  useEffect(() => () => inflight.current?.abort(), [query]);
  useEffect(() => () => rowSubmitInflight.current?.abort(), []);

  const page = register.data;
  const rows = page?.requests ?? EMPTY_REQUESTS;
  // The last submission stands beside the due date, so only a page with one needs the wider place.
  const hasSubmissions = rows.some((request) => request.lastSubmittedAt);
  const showThreads = rows.some((request) => commentCounts?.get(request.id));
  const { selectionConfig, selectionState } = useTableSelectionState({
    data: rows,
    idKey: requestKey,
    getIsItemSelectable: (row) => row.awaitingSubmission,
    selectedKeys,
    // Unticking a row narrows "every matching request" back to the rows ticked on this page.
    setSelectedKeys: (next) => {
      setAllMatching(false);
      setSelectedKeys(next);
    },
  });
  const selection = useTableSelection({ ...selectionConfig, getRowLabel: (row) => row.prompt, hasRowHighlight: false });
  const plugins = useMemo(() => ({ selection }), [selection]);
  const chosen = rows.filter((row) => selectedKeys.has(requestKey(row)));
  const selectableOnPage = rows.filter((row) => row.awaitingSubmission).length;
  const awaitingMatching = page?.awaitingMatching ?? 0;
  const pageSelected = selectableOnPage > 0 && chosen.length === selectableOnPage;
  const offersAllMatching = allMatching || (pageSelected && awaitingMatching > selectableOnPage);
  const targets = dialog?.requests ?? [];
  const targetCount = dialog?.matching?.count ?? targets.length;
  const subtitle = targetCount === 1 && targets.length === 1 ? targets[0]!.controlTitle : t("evidence.selectedRequests", { requests: requestCount(targetCount) });

  const peekKey = route.peek ? requestKey(route.peek) : null;
  const peekIndex = peekKey ? rows.findIndex((row) => requestKey(row) === peekKey) : -1;
  const peekSummary = peekIndex >= 0 ? rows[peekIndex] : undefined;
  const previousRow = peekIndex > 0 ? rows[peekIndex - 1] : undefined;
  const nextRow = peekIndex >= 0 && peekIndex < rows.length - 1 ? rows[peekIndex + 1] : undefined;

  const openPeek = (target: RegisterPeekTarget, options?: NavigateSearchOptions) => {
    onNavigateSearch(registerSearch(filters, route.page, target), { settled: true, ...options });
  };
  const closePeek = () => {
    onNavigateSearch(registerSearch(filters, route.page), { unwindPeek: true, settled: true });
  };

  const mutation = useMutation({
    mutationFn: async ({ input, requests, filters: matching, from, signal }: {
      input: BulkInput; requests: RegisterRequest[]; filters?: RegisterFilters; from: MatchingRun | null; signal: AbortSignal;
    }): Promise<BulkResult> => {
      const change = changeKey(input, requests, matching);
      const settleChange = () => {
        for (const [id, lost] of lostCalls.current) if (lost.change === change) lostCalls.current.delete(id);
      };
      // Each call has its own time limit and request ID; an exact retry of a call that failed reuses its ID.
      const send = async (target: BulkTarget) => {
        const key = JSON.stringify([target, input]);
        if (requestId.current?.key !== key) requestId.current = { key, id: createRequestId() };
        const { id } = requestId.current;
        try {
          const outcome = await ("assigneeMemberId" in input
            ? reassignRequests(access, target, input.assigneeMemberId, input.reason, id, withRequestTimeout(signal))
            : changeDueDates(access, target, input.dueOn, input.reason, id, withRequestTimeout(signal)));
          lostCalls.current.delete(id);
          return outcome;
        } catch (failure) {
          if (isOutcomeUnknown(failure)) lostCalls.current.set(id, { change, thisDialog: true });
          else if (!isAuthError(failure) && !isOutcomeStillUnknown(failure, true)) lostCalls.current.delete(id);
          throw failure;
        }
      };
      if (!matching || !from) {
        const named = requests.map((row): RequestKey => ({ controlId: row.controlId, id: row.id }));
        const outcome = await send({ requests: named });
        settleChange();
        return outcome;
      }
      let reached = from;
      while (reached.expected > 0) {
        signal.throwIfAborted();
        const outcome = await send({ matching, count: reached.expected, cursor: reached.cursor });
        reached = {
          ...reached,
          expected: outcome.remaining ?? 0,
          cursor: outcome.nextAfter && outcome.fingerprint ? { after: outcome.nextAfter, fingerprint: outcome.fingerprint } : null,
          updated: [...reached.updated, ...outcome.updated],
          skipped: [...reached.skipped, ...outcome.skipped],
        };
        runProgress.current = reached;
        setRun(reached);
      }
      settleChange();
      return reached;
    },
    onSuccess: (outcome, { input, requests }) => {
      requestId.current = null;
      setDialog(null);
      setRun(null);
      setError("");
      setSelectedKeys(new Set());
      setAllMatching(false);
      // Every matching request names no rows of its own: the page in view names those it holds.
      const named = requests.length > 0 ? requests : rows;
      setSkipped(outcome.skipped.map((key) => ({
        ...key,
        prompt: named.find((row) => row.controlId === key.controlId && row.id === key.id)?.prompt,
      })));
      if (outcome.updated.length > 0) {
        toast.done(t("assigneeMemberId" in input ? "evidence.reassigned" : "evidence.newDeadline", { requests: requestCount(outcome.updated.length) }));
      }
      void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
      for (const target of requests.length > 0 ? requests : outcome.updated) {
        void queryClient.invalidateQueries({ queryKey: evidenceRequestKeys.detail(access, target.controlId, target.id) });
      }
    },
    onError: (err, { input, requests, filters: matching, from, signal }) => {
      if (isAuthError(err)) return;
      const reached = from ? runProgress.current : null;
      // Stopped because the person left the screen or its query: the dialog is gone, so nothing is said.
      const stopped = signal.aborted;
      const unconfirmed = isUnconfirmed(changeKey(input, requests, matching));
      if (stopped) setRun(null);
      else setError(failureMessage(err, unconfirmed, input, reached));
      // What a run changed before it stopped is real, and a call whose answer never arrived may have changed more: the
      // register and those requests are read again.
      const unknown = stopped || unconfirmed;
      for (const target of reached ? reached.updated : unknown ? requests : []) {
        void queryClient.invalidateQueries({ queryKey: evidenceRequestKeys.detail(access, target.controlId, target.id) });
      }
      if (reached && !stopped && !retryable(err)) {
        // The run cannot go on as it was confirmed: the next try starts again from the register's new count.
        setRun(null);
        void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) }).then(() => {
          const fresh = queryClient.getQueryData<RegisterPage>(evidenceRegisterKeys.page(access, query));
          if (!fresh) return;
          setDialog((open) => (open?.matching ? { ...open, matching: { ...open.matching, count: fresh.awaitingMatching } } : open));
        });
      } else if (unknown || (reached && reached.expected < reached.total)) {
        void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
      }
    },
  });

  // A run longer than one call shows how far it got, while it runs and after it stopped part of the way.
  const runDone = run ? run.total - run.expected : 0;
  const resume = Boolean(run && !mutation.isPending && runDone > 0 && run.expected > 0);
  const progress = run && run.total > REGISTER_PAGE_SIZE && (mutation.isPending || resume) ? (
    <ProgressBar label={t("evidence.progress")} value={runDone} max={run.total} hasValueLabel
      formatValueLabel={() => t("evidence.runProgress", { runDone: formatNumber(runDone), second: requestCount(run.total) })} />
  ) : undefined;

  function runBulk(input: BulkInput) {
    if (targetCount === 0) return;
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    const matching = dialog?.matching;
    // A run that stopped part of the way continues from the last call that answered.
    const from = matching ? (run && run.expected > 0 && run.expected < run.total ? run : startRun(matching.count)) : null;
    runProgress.current = from;
    setRun(from);
    mutation.mutate({ input, requests: targets, filters: matching?.filters, from, signal: controller.signal });
  }

  function openForRequests(kind: "reassign" | "due", requests: RegisterRequest[]) {
    if (requests.length === 0) return;
    leaveLostCalls();
    setError("");
    setRun(null);
    setDialog({ kind, requests });
  }

  /** Opens a bulk dialog for the selection: the ticked rows, or every matching request. */
  function openForSelection(kind: "reassign" | "due") {
    if (!allMatching) {
      openForRequests(kind, chosen);
      return;
    }
    leaveLostCalls();
    setError("");
    setRun(null);
    setDialog({ kind, requests: [], matching: { filters, count: awaitingMatching } });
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
          toast.failed(evidenceText("evidence.thisRequestNoLongerWaitsForYour"));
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
        else toast.failed(evidenceText("evidence.couldNotOpenTheEvidenceRequestTry"));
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
        toast.done(evidenceText("evidence.evidenceSubmitted"));
        queryClient.setQueryData(evidenceRequestKeys.detail(access, current.controlId, current.id), saved);
        void queryClient.invalidateQueries({ queryKey: evidenceRequestKeys.detail(access, current.controlId, current.id) });
        void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (code === "evidence_request_assignee_required" || code === "evidence_request_already_submitted" || code === "evidence_request_covered") {
          setSubmittingRequest(null);
          toast.failed(code === "evidence_request_assignee_required"
            ? evidenceText("evidence.onlyTheAssignedMemberCanSubmitEvidence")
            : closedRequestMessage(code === "evidence_request_covered"));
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
          setSubmitError(evidenceText("evidence.thisRequestConflictsWithASavedOperation"));
        } else {
          setSubmitError(evidenceText("evidence.couldNotSubmitEvidenceTryAgain"));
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
      items.push({ label: evidenceText("evidence.submitEvidence"), icon: <Upload size={16} />, onClick: () => openRowSubmit(request) });
    }
    if (canManage) {
      items.push({ label: evidenceText("evidence.reassign"), icon: <UserRound size={16} />, onClick: () => openForRequests("reassign", [request]) });
      items.push({ label: evidenceText("evidence.changeDueDate"), icon: <Calendar size={16} />, onClick: () => openForRequests("due", [request]) });
    }
    return items;
  }

  // One column of two-line rows at every width (list-row spec): the prompt with its state and the "…" on the title
  // line, over control, owner and requirement codes, with the due date at the end of that line, under the state. The
  // whole row opens the peek; the "…" holds what the actions column held (submit, reassign, change due date).
  const columns: TableColumn<RegisterRequest>[] = [
    {
      key: "request",
      header: t("evidence.request"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (request) => {
        const target = { controlId: request.controlId, id: request.id };
        const items = rowMenuItems(request);
        const facts = requestMetaItems(request, commentCounts?.get(request.id));
        const stage = reviewStage(request);
        const [control, owner, requirements, threads] = facts;
        return (
          <RowSummary
            title={(
              <Link
                href={hrefForViewSearch(registerSearch(filters, route.page, target))}
                color="inherit"
                aria-current={peekKey === requestKey(request) ? "true" : undefined}
                onClick={(event) => {
                  if (!isPlainLinkClick(event)) return;
                  event.preventDefault();
                  openPeek(target);
                }}
              >
                {request.prompt}
              </Link>
            )}
            status={<EvidenceRequestStateText state={request.state} />}
            meta={<InlineFacts items={[stage, ...(narrow ? [control, owner, requirements] : facts)]} />}
            note={narrow ? threads : undefined}
            metaTitle={requestMetaTitle(request, commentCounts?.get(request.id))}
            date={<DueFact request={request} />}
            menu={items.length > 0
              ? <RegisterRowMenu label={t("evidence.moreActionsFor", { prompt: request.prompt })} items={items} />
              : undefined}
            keepsMenuSlot
            columns={[
              { key: "control", size: "detail", content: control },
              {
                key: "owner",
                size: "person",
                content: request.assigneeActive && request.assignee
                  ? <PersonCell person={request.assignee} label={personName(request.assignee)} />
                  : owner,
              },
              { key: "requirements", size: "reference", content: <CodeTags codes={request.requirements.map(({ identifier }) => identifier)} /> },
              ...(showThreads ? [commentColumn(commentCounts?.get(request.id), "short")] : []),
              {
                key: "due",
                size: hasSubmissions ? "detail" : "person",
                content: stage
                  ? <TightStack>{stage}<Text as="span" type="supporting" color="secondary"><DueFact request={request} underHeader /></Text></TightStack>
                  : <DueFact request={request} underHeader />,
              },
            ]}
          />
        );
      },
    },
  ];

  const factHeaders = [
    { key: "control", label: t("evidence.control") },
    { key: "owner", label: t("evidence.owner") },
    { key: "requirements", label: t("evidence.requirements") },
    { key: "due", label: t("evidence.due") },
    { key: "status", label: t("evidence.state") },
  ];

  const narrowed = hasActiveRegisterFilters(filters);
  // Once every selectable row of the page is ticked, the toolbar offers every matching request on every page (Astryx
  // "Select every matching row across server pages"); once taken, the offer stays as the command
  // that undoes it.
  const toolbarSelection = allMatching
    ? {
      ...selectionState,
      selectedCount: awaitingMatching,
      hasSelection: true,
      clearSelection: () => {
        setAllMatching(false);
        selectionState.clearSelection();
      },
    }
    : selectionState;
  const allMatchingToggle = offersAllMatching ? (
    <Button
      label={allMatching ? t("evidence.selectOnlyThisPage") : t("evidence.selectAllMatching", { awaitingMatching: formatNumber(awaitingMatching) })}
      variant="ghost"
      onClick={() => setAllMatching(!allMatching)}
    />
  ) : null;
  const toolbar = toolbarSelection.hasSelection && (
    <SelectionToolbarFrame
      selection={toolbarSelection}
      label={t("evidence.selectedRequestsLabel")}
      clearLabel={t("evidence.unselectAll")}
      renderSelectionLabel={(count) => (allMatching ? t("evidence.allMatchingSelected", { value: formatNumber(count) }) : t("evidence.selected", { value: formatNumber(count) }))}
      startContent={narrow ? (
        <>
          <Button label={t("evidence.reassign")} variant="secondary" onClick={() => openForSelection("reassign")} />
          <MoreMenu label={t("evidence.moreActionsForTheSelectedRequests")}
            items={[
              { label: t("evidence.changeDueDate"), onClick: () => openForSelection("due") },
              ...(offersAllMatching
                ? [{
                  label: allMatching ? t("evidence.selectOnlyThisPage") : t("evidence.selectAllMatching", { awaitingMatching: formatNumber(awaitingMatching) }),
                  onClick: () => setAllMatching(!allMatching),
                }]
                : []),
            ]} />
        </>
      ) : (
        <>
          <Button label={t("evidence.reassign")} variant="secondary" onClick={() => openForSelection("reassign")} />
          <Button label={t("evidence.changeDueDate")} variant="secondary" onClick={() => openForSelection("due")} />
          {allMatchingToggle}
        </>
      )}
    />
  );

  // Pages by number, as Controls does: Previous and Next move one page either way, and the URL keeps the page.
  const onFirstPage = route.page === 1;
  const totalPages = Math.max(1, Math.ceil((page?.matching ?? 0) / REGISTER_PAGE_SIZE));
  const pagination = (totalPages > 1 || !onFirstPage) ? (
    <Pager label={t("evidence.evidenceRequestPages")} page={route.page} pageSize={REGISTER_PAGE_SIZE}
      totalItems={page?.matching ?? 0} itemCount={rows.length} totalPages={Math.max(totalPages, route.page)}
      isDisabled={register.isFetching}
      getPageHref={(target) => hrefForViewSearch(registerSearch(filters, Math.max(1, target)))} />
  ) : undefined;

  const notice = (register.isError || skipped.length > 0) ? (
    <ContentStack>
      {register.isError && (
        <PageFailure
          kind={page ? "refresh" : "load"}
          announcement="alert"
          title={page ? t("evidence.theEvidenceRequestsCouldNotBeRefreshed") : t("evidence.theEvidenceRequestsCouldNotBeLoaded")}
          description={page ? t("evidence.showingTheLastLoadedList") : undefined}
          onRetry={() => void register.refetch()}
        />
      )}
      {skipped.length > 0 && (
        <Banner status="warning" title={t("evidence.leftAsTheyWere", { value: requestCount(skipped.length) })}
          description={skipped.map(({ prompt, reason }) => t("evidence.skippedPrompt", { prompt: prompt ?? t("evidence.requestFallback"), reason: SKIP_REASONS[reason] })).join(" ")}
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
      <OverlayPresence value={dialog?.kind === "reassign" ? { subtitle, targets, count: targetCount, progress, resume } : null}>
        {(active) => (
          <ReassignEvidenceRequestDialog access={access}
            request={{ controlTitle: active.subtitle, assigneeMemberId: active.targets[0]?.assigneeMemberId ?? "",
              assigneeMemberIds: active.targets.map((row) => (row.assigneeActive ? row.assigneeMemberId : "")),
              count: active.count }}
            busy={mutation.isPending} error={error} progress={active.progress} resume={active.resume}
            onAuthFailure={onAccessChange}
            onCancel={() => setDialog(null)}
            onConfirm={runBulk} />
        )}
      </OverlayPresence>
      <OverlayPresence value={dialog?.kind === "due" ? { subtitle, count: targetCount, progress, resume } : null}>
        {(active) => (
          <DueDateDialog subtitle={active.subtitle} count={active.count} busy={mutation.isPending} error={error}
            progress={active.progress} resume={active.resume}
            onCancel={() => setDialog(null)}
            onConfirm={runBulk} />
        )}
      </OverlayPresence>
    </>
  );

  // Keep filters available while the selection floats over the register.
  const filterToolbar = (
    <SelectionToolbarSlot
      filterBar={(
        <EvidenceSections
          current="requests"
          end={page ? (
            <Filters
              page={page}
              filters={filters}
              searchDraft={searchDraft}
              narrow={narrow}
              onSearchChange={(value) => setSearchDraft(capRegisterSearch(value))}
              onFilter={(facet, values) => onNavigateSearch(registerSearch({ ...filters, [facet]: values }), { settled: true })}
            />
          ) : null}
        />
      )}
      selectionToolbar={!isAutoHeight ? (toolbar || undefined) : undefined}
    />
  );

  return (
    <Page
      type="register"
      toolbar={filterToolbar}
      primaryAction={canManage ? <Button label={t("evidence.requestEvidence")} variant="primary" onClick={() => setCreating(true)} /> : undefined}
      notice={notice}
      overlays={overlays}
    >
      {page ? (
        <ContentStack>
          {rows.length === 0 ? (
            !onFirstPage && page.matching > 0 ? (
              <EmptyState variant="no-results"
                action={<ActionLink href={hrefForViewSearch(registerSearch(filters))} label={t("evidence.goToTheFirstPage")} />}>
                {t("evidence.noRequestsOnThisPage")}
              </EmptyState>
            ) : narrowed ? (
              <EmptyState variant="no-results"
                action={(
                  <Button
                    label={t("evidence.clearFilters")}
                    variant="secondary"
                    onClick={() => onNavigateSearch(registerSearch(EMPTY_REGISTER_FILTERS), { settled: true })}
                  />
                )}>
                {t("evidence.noRequestsMatch")}
              </EmptyState>
            ) : (
              <EmptyState variant="first-use"
                action={canManage ? <Button label={t("evidence.requestEvidence")} variant="secondary" onClick={() => setCreating(true)} /> : undefined}>
                {t("evidence.noEvidenceRequestsYet")}
              </EmptyState>
            )
          ) : (
            <RegisterTable
              kind="records"
              factHeaders={factHeaders}
              aria-label={t("evidence.evidenceRequests")}
              aria-busy={register.isFetching}
              data={rows}
              idKey={requestKey}
              columns={columns}
              isOneColumnList
              plugins={plugins}
              pagination={pagination}
            />
          )}
          {isAutoHeight && toolbar}
          {rows.length === 0 && pagination}
          {/* Counts already include every filter except State. Only State alone has an unfiltered baseline. */}
          {filters.state.length > 0 && !hasActiveRegisterFilters({ ...filters, state: [] }) && !register.isPlaceholderData && (
            <FilterFooter total={page.counts.total} matching={page.matching}
              onClear={page.matching ? () => onNavigateSearch(registerSearch(EMPTY_REGISTER_FILTERS), { settled: true }) : undefined} />
          )}
        </ContentStack>
      ) : !register.isError && <PageSkeleton kind="register" label={t("evidence.loadingEvidenceRequests")} rows={3} />}
    </Page>
  );
}
