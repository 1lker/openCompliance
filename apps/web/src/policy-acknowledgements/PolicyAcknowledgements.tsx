import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { MemberPerson } from "../people/useMemberPeople";
import {
  triggerBlobDownload,
  type Policy,
  type PolicyRecipientState,
  type PolicyRevision,
  type PolicyRosterCounts,
} from "../policies/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import {
  Actions,
  ContentStack,
  Facts,
  FilterBar,
  FilterSelector,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  PageFailure,
  RecordPages,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog, FormDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import ReassignRecipientDialog from "./ReassignRecipientDialog";
import {
  addPolicyRoundRecipients,
  createDirectoryExclusion,
  createPolicyDistributionRound,
  exportPolicyDistributionRound,
  getPolicyDistribution,
  getPolicyDistributionRound,
  listPolicyAssignments,
  remindPolicyRound,
  type Assignment,
  type PolicyDistributionEvent,
  type PolicyDistributionEventKind,
  type PolicyDistributionOverview,
  type PolicyDistributionRecipient,
  type PolicyDistributionRoundDetail,
  type PolicyDistributionRoundSummary,
  type PolicyDistributionTrigger,
} from "./transport";
import { useAudiencePeoplePicker } from "./useAudiencePeoplePicker";

type StatusFilter = "all" | PolicyRecipientState;

type RoundQueryKey = {
  roundId: string;
  statusFilter: StatusFilter;
  searchQuery: string;
};

type LoadedRoundDetail = {
  key: RoundQueryKey;
  page: number;
  cursors: Array<string | null>;
  historyPage: number;
  historyCursors: Array<string | null>;
  detail: PolicyDistributionRoundDetail;
};

type LoadRoundOptions = {
  before?: string | null;
  page?: number;
  cursors?: Array<string | null>;
  historyBefore?: string | null;
  historyPage?: number;
  historyCursors?: Array<string | null>;
  mode?: "initial" | "recipients_page" | "history_page";
};

/** A page of a round's recipients or history that could not be read, with what Retry needs to read it again. */
type RoundPageFailure = {
  kind: "recipients" | "history";
  roundId: string;
  options: LoadRoundOptions;
};

/** A page of direct assignments that could not be read. */
type LegacyPageFailure = {
  before: string | null;
  page: number;
  cursors: Array<string | null>;
};

function sameRoundQueryKey(left: RoundQueryKey, right: RoundQueryKey): boolean {
  return (
    left.roundId === right.roundId &&
    left.statusFilter === right.statusFilter &&
    left.searchQuery === right.searchQuery
  );
}

const TRIGGER_LABELS: Record<PolicyDistributionTrigger, string> = {
  initial: "Initial distribution",
  material_revision: "Material revision",
  renewal: "Renewal",
  reissue: "Reissue",
};

const EVENT_LABELS: Record<PolicyDistributionEventKind, string> = {
  round_issued: "Round issued",
  joiner_added: "Joiner added",
  leaver_closed: "Leaver closed",
  recipient_excluded: "Excluded",
  exclusion_lifted: "Exclusion lifted",
  recipient_reassigned: "Reassigned",
  recipient_reminded: "Reminder sent",
  recipient_acknowledged: "Acknowledged",
};

const STATUS_FILTER_OPTIONS: Array<{ value: StatusFilter; label: string }> = [
  { value: "all", label: "All statuses" },
  { value: "pending", label: "Pending" },
  { value: "overdue", label: "Overdue" },
  { value: "acknowledged", label: "Acknowledged" },
  { value: "excluded", label: "Excluded" },
  { value: "not_required", label: "Not required" },
];

const LEGACY_ROUND_VALUE = "__legacy__";

function todayUtcIso(): string {
  return new Date().toISOString().slice(0, 10);
}

function roundLabel(round: PolicyDistributionRoundSummary): string {
  const closedNote = round.closedAt ? " · Closed" : "";
  return `Round ${round.roundNumber} · Revision ${round.revision} (${TRIGGER_LABELS[round.trigger]})${closedNote}`;
}

function reminderSummaryMessage(reminded: number, alreadyToday: number, suppressed: number, skippedClosed: number): string {
  const parts: string[] = [];
  if (reminded > 0) parts.push(`Queued ${reminded} ${reminded === 1 ? "reminder" : "reminders"}`);
  if (alreadyToday > 0) parts.push(`${alreadyToday} already reminded today`);
  if (suppressed > 0) parts.push(`${suppressed} without email delivery`);
  if (skippedClosed > 0) parts.push(`${skippedClosed} already closed`);
  return parts.length > 0 ? `${parts.join(" · ")}.` : "No open recipients needed a reminder.";
}

function RecipientStatusCell({ recipient }: { recipient: PolicyDistributionRecipient }) {
  if (recipient.state === "overdue") {
    return <DueText date={recipient.dueOn} state="overdue" />;
  }
  return <LifecycleText kind="policy_acknowledgement" state={recipient.state} />;
}

function RecipientDetailCell({ recipient }: { recipient: PolicyDistributionRecipient }) {
  if (recipient.state === "acknowledged") {
    return (
      <ItemLines
        lead={
          <Text>
            {recipient.acknowledgedAt ? (
              <>
                Acknowledged <DateText value={recipient.acknowledgedAt} withTime />
              </>
            ) : (
              "Acknowledged"
            )}
          </Text>
        }
        supporting={
          recipient.acknowledgedRevisionDigest ? (
            <MachineText
              type="supporting"
              color="secondary"
              title={recipient.acknowledgedRevisionDigest}
            >
              {truncateMiddle(recipient.acknowledgedRevisionDigest)}
            </MachineText>
          ) : undefined
        }
      />
    );
  }
  if (recipient.state === "excluded" || recipient.state === "not_required") {
    return (
      <ItemLines
        lead={<Text color="secondary">{recipient.closedReason ?? "Closed"}</Text>}
        supporting={
          recipient.closedAt ? (
            <Text type="supporting" color="secondary">
              <DateText value={recipient.closedAt} />
            </Text>
          ) : undefined
        }
      />
    );
  }
  if (recipient.state === "overdue") {
    return (
      <ItemLines
        lead={
          recipient.lastRemindedAt ? (
            <Text color="secondary">
              Reminded {recipient.reminderCount}× · <DateText value={recipient.lastRemindedAt} />
            </Text>
          ) : (
            <Text color="secondary">
              Added <DateText value={recipient.addedAt} />
            </Text>
          )
        }
        supporting={
          recipient.lastRemindedAt ? (
            <Text type="supporting" color="secondary">
              Added <DateText value={recipient.addedAt} />
            </Text>
          ) : undefined
        }
      />
    );
  }
  return (
    <ItemLines
      lead={
        <Text>
          Due <DateText value={recipient.dueOn} />
        </Text>
      }
      supporting={
        recipient.lastRemindedAt ? (
          <Text type="supporting" color="secondary">
            Reminded {recipient.reminderCount}× · <DateText value={recipient.lastRemindedAt} />
          </Text>
        ) : (
          <Text type="supporting" color="secondary">
            Added <DateText value={recipient.addedAt} />
          </Text>
        )
      }
    />
  );
}

export default function PolicyAcknowledgements({
  access,
  policy,
  inForceRevision,
  lastPublishedRevision,
  initialStatus,
  canManage = true,
  onStatusChange,
  refreshKey = 0,
  preferredRoundId,
  onPreferredRoundApplied,
  onScopeError,
}: {
  access: WorkspaceAccess;
  policy: Policy;
  inForceRevision: PolicyRevision | null;
  lastPublishedRevision: PolicyRevision | null;
  initialStatus?: PolicyRecipientState;
  canManage?: boolean;
  onStatusChange?: (status: PolicyRecipientState | undefined) => void;
  refreshKey?: number;
  preferredRoundId?: string;
  onPreferredRoundApplied?: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const toast = useActionToast();
  const retired = policy.retiredAt !== null;

  const [overview, setOverview] = useState<PolicyDistributionOverview | null>(null);
  const [overviewStatus, setOverviewStatus] = useState<"loading" | "ready" | "error">("loading");
  const [selectedRoundId, setSelectedRoundId] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<StatusFilter>(initialStatus ?? "all");
  const [searchQuery, setSearchQuery] = useState("");
  const trimmedSearch = searchQuery.trim();

  const [loadedRound, setLoadedRound] = useState<LoadedRoundDetail | null>(null);
  const [roundStatus, setRoundStatus] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [pagingMore, setPagingMore] = useState(false);
  const [historyPaging, setHistoryPaging] = useState(false);
  const [loadingOlderRounds, setLoadingOlderRounds] = useState(false);
  const [roundPageFailure, setRoundPageFailure] = useState<RoundPageFailure | null>(null);
  const [legacyPageFailure, setLegacyPageFailure] = useState<LegacyPageFailure | null>(null);

  const [legacyAssignments, setLegacyAssignments] = useState<Assignment[]>([]);
  const [legacyNextBefore, setLegacyNextBefore] = useState<string | null>(null);
  const [legacyPage, setLegacyPage] = useState(1);
  const [legacyCursors, setLegacyCursors] = useState<Array<string | null>>([null]);
  const [legacyStatus, setLegacyStatus] = useState<"idle" | "loading" | "ready" | "error">("idle");

  const [reminding, setReminding] = useState(false);
  const [exporting, setExporting] = useState(false);

  const [confirmRenewal, setConfirmRenewal] = useState(false);
  const [renewalBusy, setRenewalBusy] = useState(false);
  const [renewalError, setRenewalError] = useState("");

  const [reassignTarget, setReassignTarget] = useState<PolicyDistributionRecipient | null>(null);
  const [excludeTarget, setExcludeTarget] = useState<PolicyDistributionRecipient | null>(null);
  const [excludeReason, setExcludeReason] = useState("");
  const [excludeFieldError, setExcludeFieldError] = useState("");
  const [excludeSubmitError, setExcludeSubmitError] = useState("");
  const [excludeBusy, setExcludeBusy] = useState(false);

  const [addRecipientsOpen, setAddRecipientsOpen] = useState(false);
  const [addPersonIds, setAddPersonIds] = useState<string[]>([]);
  const [addDueOn, setAddDueOn] = useState<ISODateString | undefined>(undefined);
  const [addDueDateRejected, setAddDueDateRejected] = useState(false);
  const [addBusy, setAddBusy] = useState(false);
  const [addError, setAddError] = useState("");

  const overviewRef = useRef<PolicyDistributionOverview | null>(null);
  const overviewScopeRef = useRef(`${access.workspaceId}:${policy.id}`);
  const overviewScopeKey = `${access.workspaceId}:${policy.id}`;
  if (overviewScopeRef.current !== overviewScopeKey) {
    overviewScopeRef.current = overviewScopeKey;
    overviewRef.current = null;
  }

  const overviewAbort = useRef<AbortController | null>(null);
  const olderRoundsAbort = useRef<AbortController | null>(null);
  const roundAbort = useRef<AbortController | null>(null);
  const remindAbort = useRef<AbortController | null>(null);
  const exportAbort = useRef<AbortController | null>(null);
  const renewalAbort = useRef<AbortController | null>(null);
  const excludeAbort = useRef<AbortController | null>(null);
  const addAbort = useRef<AbortController | null>(null);

  const remindRequestRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const renewalRequestRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const excludeRequestRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const addRequestRef = useRef<{ key: string; id: string } | undefined>(undefined);

  const sectionMenuRef = useRef<HTMLButtonElement>(null);
  const renewalButtonRef = useRef<HTMLButtonElement>(null);
  const rowMenuRefs = useRef(new Map<string, HTMLButtonElement>());
  const dialogOpenerRef = useRef<HTMLElement | null>(null);

  const appliedPreferredRoundRef = useRef<string | undefined>(undefined);
  const onPreferredRoundAppliedRef = useRef(onPreferredRoundApplied);
  onPreferredRoundAppliedRef.current = onPreferredRoundApplied;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  const bindRowMenuRef = useCallback(
    (recipientId: string) => (button: HTMLButtonElement | null) => {
      if (button) rowMenuRefs.current.set(recipientId, button);
      else rowMenuRefs.current.delete(recipientId);
    },
    [],
  );

  useEffect(() => {
    if (!preferredRoundId) {
      appliedPreferredRoundRef.current = undefined;
    }
  }, [preferredRoundId]);

  useEffect(
    () => () => {
      olderRoundsAbort.current?.abort();
      remindAbort.current?.abort();
      exportAbort.current?.abort();
      renewalAbort.current?.abort();
      excludeAbort.current?.abort();
      addAbort.current?.abort();
      remindRequestRef.current = undefined;
      renewalRequestRef.current = undefined;
      excludeRequestRef.current = undefined;
      addRequestRef.current = undefined;
    },
    [policy.id],
  );

  useEffect(() => {
    overviewRef.current = null;
    setOverview(null);
  }, [access.workspaceId, policy.id]);

  const patchOverviewRoundSummary = useCallback((updatedRound: PolicyDistributionRoundSummary) => {
    setOverview((prev) => {
      if (!prev || prev.policyId !== updatedRound.policyId) return prev;
      const index = prev.rounds.findIndex((round) => round.id === updatedRound.id);
      if (index === -1) return prev;
      const nextRounds = [...prev.rounds];
      nextRounds[index] = updatedRound;
      const next: PolicyDistributionOverview = {
        ...prev,
        rounds: nextRounds,
        latestOpenCounts:
          prev.latestOpenRoundId === updatedRound.id ? updatedRound.counts : prev.latestOpenCounts,
      };
      overviewRef.current = next;
      return next;
    });
  }, []);

  useEffect(() => {
    setStatusFilter(initialStatus ?? "all");
  }, [initialStatus]);

  const loadOverview = useCallback(() => {
    overviewAbort.current?.abort();
    olderRoundsAbort.current?.abort();
    setLoadingOlderRounds(false);
    const controller = new AbortController();
    overviewAbort.current = controller;
    setOverviewStatus("loading");

    void getPolicyDistribution(access, policy.id, withRequestTimeout(controller.signal)).then(
      (data) => {
        if (controller.signal.aborted) return;
        const prev = overviewRef.current;
        const sameScope =
          prev !== null &&
          prev.policyId === data.policyId &&
          prev.access.workspaceId === data.access.workspaceId;
        const page1Ids = new Set(data.rounds.map((round) => round.id));
        const overlapsPrevious = sameScope && prev.rounds.some((round) => page1Ids.has(round.id));
        const preservedOlder = overlapsPrevious
          ? prev.rounds.filter((round) => !page1Ids.has(round.id))
          : [];
        const mergedRounds = [...data.rounds, ...preservedOlder];
        const mergedNextBefore =
          preservedOlder.length > 0 && data.nextBefore !== null
            ? prev!.nextBefore
            : data.nextBefore;
        const merged: PolicyDistributionOverview = {
          ...data,
          rounds: mergedRounds,
          nextBefore: mergedNextBefore,
        };
        overviewRef.current = merged;
        setOverview(merged);
        setOverviewStatus("ready");
        const shouldApplyPreferred =
          Boolean(preferredRoundId) &&
          preferredRoundId !== appliedPreferredRoundRef.current &&
          mergedRounds.some((round) => round.id === preferredRoundId);
        if (shouldApplyPreferred && preferredRoundId) {
          appliedPreferredRoundRef.current = preferredRoundId;
          onPreferredRoundAppliedRef.current?.();
        }
        setSelectedRoundId((current) => {
          if (shouldApplyPreferred && preferredRoundId) return preferredRoundId;
          if (current === LEGACY_ROUND_VALUE && merged.legacyAssignmentsCount > 0) return current;
          if (current && mergedRounds.some((round) => round.id === current)) return current;
          if (merged.latestOpenRoundId) return merged.latestOpenRoundId;
          if (mergedRounds[0]) return mergedRounds[0].id;
          if (merged.legacyAssignmentsCount > 0) return LEGACY_ROUND_VALUE;
          return null;
        });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isScopeFailure(failure)) {
          onScopeErrorRef.current(failure);
          return;
        }
        setOverviewStatus("error");
      },
    );
  }, [access, policy.id, preferredRoundId]);

  useEffect(() => {
    loadOverview();
    return () => {
      overviewAbort.current?.abort();
      olderRoundsAbort.current?.abort();
    };
  }, [loadOverview, refreshKey]);

  async function loadOlderRounds() {
    if (!overview?.nextBefore || loadingOlderRounds) return;
    olderRoundsAbort.current?.abort();
    const controller = new AbortController();
    olderRoundsAbort.current = controller;
    setLoadingOlderRounds(true);
    try {
      const data = await getPolicyDistribution(
        access,
        policy.id,
        withRequestTimeout(controller.signal),
        { before: overview.nextBefore },
      );
      if (controller.signal.aborted) return;
      setOverview((prev) => {
        if (!prev) {
          overviewRef.current = data;
          return data;
        }
        const seen = new Set(prev.rounds.map((round) => round.id));
        const appended = data.rounds.filter((round) => !seen.has(round.id));
        const next: PolicyDistributionOverview = {
          ...prev,
          rounds: [...prev.rounds, ...appended],
          nextBefore: data.nextBefore,
        };
        overviewRef.current = next;
        return next;
      });
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        return;
      }
      toast.failed("Could not load older distribution rounds.");
    } finally {
      if (olderRoundsAbort.current === controller) olderRoundsAbort.current = null;
      if (!controller.signal.aborted) setLoadingOlderRounds(false);
    }
  }

  const loadRound = useCallback(
    (roundId: string, options: LoadRoundOptions = {}) => {
      const {
        before = null,
        page = 1,
        cursors = [null],
        historyBefore = null,
        historyPage = 1,
        historyCursors = [null],
        mode = "initial",
      } = options;
      const queryKey: RoundQueryKey = {
        roundId,
        statusFilter,
        searchQuery: trimmedSearch,
      };
      roundAbort.current?.abort();
      const controller = new AbortController();
      roundAbort.current = controller;
      setRoundPageFailure(null);
      if (mode === "recipients_page") {
        setPagingMore(true);
        setHistoryPaging(false);
      } else if (mode === "history_page") {
        setHistoryPaging(true);
        setPagingMore(false);
      } else {
        setPagingMore(false);
        setHistoryPaging(false);
        setRoundStatus("loading");
      }

      void getPolicyDistributionRound(
        access,
        policy.id,
        roundId,
        {
          status: statusFilter === "all" ? undefined : statusFilter,
          q: trimmedSearch || undefined,
          before,
          historyBefore,
        },
        withRequestTimeout(controller.signal),
      ).then(
        (detail) => {
          if (controller.signal.aborted) return;
          setLoadedRound({
            key: queryKey,
            page,
            cursors: cursors.slice(0, page),
            historyPage,
            historyCursors: historyCursors.slice(0, historyPage),
            detail,
          });
          patchOverviewRoundSummary(detail.round);
          setRoundStatus("ready");
          setPagingMore(false);
          setHistoryPaging(false);
        },
        (failure: unknown) => {
          if (controller.signal.aborted) return;
          setPagingMore(false);
          setHistoryPaging(false);
          if (isScopeFailure(failure)) {
            onScopeErrorRef.current(failure);
            return;
          }
          if (mode === "initial") {
            setRoundStatus("error");
            return;
          }
          setRoundPageFailure({
            kind: mode === "history_page" ? "history" : "recipients",
            roundId,
            options: { before, page, cursors, historyBefore, historyPage, historyCursors, mode },
          });
        },
      );
    },
    [access, patchOverviewRoundSummary, policy.id, statusFilter, trimmedSearch],
  );

  const loadLegacy = useCallback(
    (
      before: string | null = null,
      targetPage = 1,
      nextCursors: Array<string | null> = [null],
      isPageChange = false,
    ) => {
      if (!lastPublishedRevision) return;
      roundAbort.current?.abort();
      const controller = new AbortController();
      roundAbort.current = controller;
      setHistoryPaging(false);
      setLegacyPageFailure(null);
      if (isPageChange) {
        setPagingMore(true);
      } else {
        setPagingMore(false);
        setLegacyStatus("loading");
      }

      void listPolicyAssignments(access, lastPublishedRevision, before, withRequestTimeout(controller.signal)).then(
        (page) => {
          if (controller.signal.aborted) return;
          setLegacyAssignments(page.items);
          setLegacyNextBefore(page.nextBefore);
          setLegacyPage(targetPage);
          setLegacyCursors(nextCursors.slice(0, targetPage));
          setLegacyStatus("ready");
          setPagingMore(false);
        },
        (failure: unknown) => {
          if (controller.signal.aborted) return;
          setPagingMore(false);
          if (isScopeFailure(failure)) {
            onScopeErrorRef.current(failure);
            return;
          }
          if (!isPageChange) setLegacyStatus("error");
          else setLegacyPageFailure({ before, page: targetPage, cursors: nextCursors });
        },
      );
    },
    [access, lastPublishedRevision],
  );

  useEffect(() => {
    if (overviewStatus !== "ready" || !selectedRoundId) return undefined;
    if (selectedRoundId === LEGACY_ROUND_VALUE) {
      loadLegacy(null);
    } else {
      loadRound(selectedRoundId);
    }
    return () => roundAbort.current?.abort();
  }, [loadLegacy, loadRound, overviewStatus, selectedRoundId]);

  const selectedRoundSummary = useMemo(
    () => (overview && selectedRoundId ? overview.rounds.find((round) => round.id === selectedRoundId) ?? null : null),
    [overview, selectedRoundId],
  );
  const activeQueryKey: RoundQueryKey | null = selectedRoundId
    ? { roundId: selectedRoundId, statusFilter, searchQuery: trimmedSearch }
    : null;
  const matchingRoundDetail =
    loadedRound && selectedRoundId && loadedRound.detail.round.id === selectedRoundId
      ? loadedRound.detail
      : null;
  const isLoadedQueryCurrent = Boolean(
    activeQueryKey &&
      loadedRound &&
      sameRoundQueryKey(loadedRound.key, activeQueryKey),
  );
  const recipientPage = isLoadedQueryCurrent && loadedRound ? loadedRound.page : 1;
  const recipientCursors = isLoadedQueryCurrent && loadedRound ? loadedRound.cursors : [null];
  const historyPage = isLoadedQueryCurrent && loadedRound ? loadedRound.historyPage : 1;
  const historyCursors = isLoadedQueryCurrent && loadedRound ? loadedRound.historyCursors : [null];
  const canPageRecipients = Boolean(
    isLoadedQueryCurrent &&
      roundStatus !== "loading" &&
      !pagingMore &&
      !historyPaging,
  );
  const canPageHistory = Boolean(
    isLoadedQueryCurrent &&
      roundStatus !== "loading" &&
      !pagingMore &&
      !historyPaging,
  );
  const recipientsPageFailed =
    roundPageFailure?.kind === "recipients" && roundPageFailure.roundId === matchingRoundDetail?.round.id;
  const historyPageFailed =
    roundPageFailure?.kind === "history" && roundPageFailure.roundId === matchingRoundDetail?.round.id;
  const activeRound = matchingRoundDetail?.round ?? selectedRoundSummary;
  const activeReassign = useMemo(
    () => (reassignTarget && activeRound ? { roundId: activeRound.id, recipient: reassignTarget } : null),
    [activeRound?.id, reassignTarget],
  );
  const isLegacyView = selectedRoundId === LEGACY_ROUND_VALUE;
  const isRoundClosed = Boolean(activeRound?.closedAt);

  const handleAddPeopleScopeError = useCallback((failure: unknown) => {
    onScopeErrorRef.current(failure);
    setAddRecipientsOpen(false);
  }, []);

  const addPeoplePicker = useAudiencePeoplePicker({
    access,
    enabled: canManage && addRecipientsOpen && Boolean(activeRound),
    activeOnly: true,
    onScopeError: handleAddPeopleScopeError,
  });

  function goToRecipientsPage(target: number) {
    if (!canPageRecipients || !matchingRoundDetail || target < 1 || target === recipientPage) return;
    const currentHistoryBefore = historyCursors[historyPage - 1] ?? null;
    if (target === 1) {
      loadRound(matchingRoundDetail.round.id, {
        before: null,
        page: 1,
        cursors: [null],
        historyBefore: currentHistoryBefore,
        historyPage,
        historyCursors,
        mode: "recipients_page",
      });
      return;
    }
    if (target <= recipientCursors.length) {
      loadRound(matchingRoundDetail.round.id, {
        before: recipientCursors[target - 1] ?? null,
        page: target,
        cursors: recipientCursors.slice(0, target),
        historyBefore: currentHistoryBefore,
        historyPage,
        historyCursors,
        mode: "recipients_page",
      });
      return;
    }
    if (target === recipientPage + 1 && matchingRoundDetail.nextBefore) {
      const nextCursors = [...recipientCursors.slice(0, target - 1), matchingRoundDetail.nextBefore];
      loadRound(matchingRoundDetail.round.id, {
        before: matchingRoundDetail.nextBefore,
        page: target,
        cursors: nextCursors,
        historyBefore: currentHistoryBefore,
        historyPage,
        historyCursors,
        mode: "recipients_page",
      });
    }
  }

  function goToHistoryPage(target: number) {
    if (!canPageHistory || !matchingRoundDetail || target < 1 || target === historyPage) return;
    const currentBefore = recipientCursors[recipientPage - 1] ?? null;
    if (target === 1) {
      loadRound(matchingRoundDetail.round.id, {
        before: currentBefore,
        page: recipientPage,
        cursors: recipientCursors,
        historyBefore: null,
        historyPage: 1,
        historyCursors: [null],
        mode: "history_page",
      });
      return;
    }
    if (target <= historyCursors.length) {
      loadRound(matchingRoundDetail.round.id, {
        before: currentBefore,
        page: recipientPage,
        cursors: recipientCursors,
        historyBefore: historyCursors[target - 1] ?? null,
        historyPage: target,
        historyCursors: historyCursors.slice(0, target),
        mode: "history_page",
      });
      return;
    }
    if (target === historyPage + 1 && matchingRoundDetail.nextHistoryBefore) {
      const nextCursors = [...historyCursors.slice(0, target - 1), matchingRoundDetail.nextHistoryBefore];
      loadRound(matchingRoundDetail.round.id, {
        before: currentBefore,
        page: recipientPage,
        cursors: recipientCursors,
        historyBefore: matchingRoundDetail.nextHistoryBefore,
        historyPage: target,
        historyCursors: nextCursors,
        mode: "history_page",
      });
    }
  }

  function goToLegacyPage(target: number) {
    if (legacyStatus === "loading" || pagingMore || target < 1 || target === legacyPage) return;
    if (target === 1) {
      loadLegacy(null, 1, [null], true);
      return;
    }
    if (target <= legacyCursors.length) {
      loadLegacy(legacyCursors[target - 1] ?? null, target, legacyCursors.slice(0, target), true);
      return;
    }
    if (target === legacyPage + 1 && legacyNextBefore) {
      const nextCursors = [...legacyCursors.slice(0, target - 1), legacyNextBefore];
      loadLegacy(legacyNextBefore, target, nextCursors, true);
    }
  }

  const anyDialogOpen = Boolean(
    (reassignTarget && activeRound) ||
      excludeTarget ||
      confirmRenewal ||
      (addRecipientsOpen && activeRound),
  );
  const anyDialogOpenRef = useRef(anyDialogOpen);
  anyDialogOpenRef.current = anyDialogOpen;
  const wasDialogOpen = useRef(false);

  useLayoutEffect(() => {
    if (wasDialogOpen.current && !anyDialogOpen) {
      const saved = dialogOpenerRef.current;
      dialogOpenerRef.current = null;
      const target =
        saved && saved.isConnected
          ? saved
          : sectionMenuRef.current?.isConnected
            ? sectionMenuRef.current
            : renewalButtonRef.current;
      if (target && target.isConnected) {
        target.focus();
        window.requestAnimationFrame(() => {
          if (anyDialogOpenRef.current) return;
          if (target.isConnected) target.focus();
        });
      }
    }
    wasDialogOpen.current = anyDialogOpen;
  }, [anyDialogOpen]);

  function applyRoundMutationDetail(updated: PolicyDistributionRoundDetail) {
    patchOverviewRoundSummary(updated.round);
    if (statusFilter === "all" && trimmedSearch === "") {
      setLoadedRound({
        key: { roundId: updated.round.id, statusFilter: "all", searchQuery: "" },
        page: 1,
        cursors: [null],
        historyPage: 1,
        historyCursors: [null],
        detail: updated,
      });
    } else {
      loadRound(updated.round.id);
    }
  }

  const roundSelectorOptions = useMemo(() => {
    const items = (overview?.rounds ?? []).map((round) => ({
      value: round.id,
      label: roundLabel(round),
    }));
    if (overview && overview.legacyAssignmentsCount > 0) {
      items.push({
        value: LEGACY_ROUND_VALUE,
        label: `Direct assignments (${overview.legacyAssignmentsCount})`,
      });
    }
    return items;
  }, [overview]);

  const counts: PolicyRosterCounts | null = matchingRoundDetail?.counts ?? selectedRoundSummary?.counts ?? null;
  const roundDueInPast = Boolean(activeRound && activeRound.dueOn < todayUtcIso());
  // The round's number and revision are already in the round selector under the summary, and an overdue round's due
  // date is already in the Overdue fact; the summary adds only what neither of them says.
  const roundDueFact: { label: string; value: ReactNode } | null = (() => {
    if (!activeRound || !counts) return null;
    const dueIsOverdueFact = roundDueInPast && counts.overdue > 0;
    if (dueIsOverdueFact) {
      return activeRound.nextRenewalOn
        ? { label: "Renewal due", value: <DateText value={activeRound.nextRenewalOn} /> }
        : null;
    }
    return {
      label: "Due",
      value: activeRound.nextRenewalOn ? (
        <TightStack>
          <DateText value={activeRound.dueOn} />
          <Text type="supporting" color="secondary">
            Renewal due <DateText value={activeRound.nextRenewalOn} />
          </Text>
        </TightStack>
      ) : (
        <DateText value={activeRound.dueOn} />
      ),
    };
  })();

  const renewalDue = Boolean(overview?.rounds[0]?.renewalDue);
  const hasSavedAudience = Boolean(
    overview && (overview.audienceRules.groups.length > 0 || overview.audienceRules.people.length > 0),
  );
  const canStartRenewal = Boolean(
    canManage && inForceRevision && !retired && overview && (overview.rounds.length > 0 || hasSavedAudience),
  );

  async function handleRemind(recipientIds?: string[]) {
    if (!activeRound || reminding || isRoundClosed) return;
    const normalizedIds = recipientIds ? [...recipientIds].sort() : null;
    const key = JSON.stringify([policy.id, activeRound.id, normalizedIds]);
    if (remindRequestRef.current?.key !== key) {
      remindRequestRef.current = { key, id: createRequestId() };
    }
    const { id: requestId } = remindRequestRef.current;

    remindAbort.current?.abort();
    const controller = new AbortController();
    remindAbort.current = controller;
    setReminding(true);
    try {
      const response = await remindPolicyRound(
        access,
        policy.id,
        activeRound.id,
        recipientIds,
        requestId,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      remindRequestRef.current = undefined;
      toast.done(
        reminderSummaryMessage(
          response.remindedCount,
          response.alreadyRemindedTodayCount,
          response.suppressedCount,
          response.skippedClosedCount,
        ),
      );
      loadRound(activeRound.id);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") {
        remindRequestRef.current = undefined;
        toast.failed("This reminder request conflicted with a previous attempt. Try again.");
      } else {
        toast.failed("Could not send reminders. Try again.");
      }
    } finally {
      if (remindAbort.current === controller) remindAbort.current = null;
      if (!controller.signal.aborted) setReminding(false);
    }
  }

  async function handleExport(format: "csv" | "json") {
    if (!activeRound || exporting) return;
    exportAbort.current?.abort();
    const controller = new AbortController();
    exportAbort.current = controller;
    setExporting(true);
    try {
      const exported = await exportPolicyDistributionRound(
        access,
        policy.id,
        activeRound.id,
        format,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      triggerBlobDownload(exported.blob, exported.filename);
      toast.done(`Exported round ${activeRound.roundNumber} as ${format.toUpperCase()}.`);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        return;
      }
      toast.failed(`Could not export round ${activeRound.roundNumber} as ${format.toUpperCase()}.`);
    } finally {
      if (exportAbort.current === controller) exportAbort.current = null;
      if (!controller.signal.aborted) setExporting(false);
    }
  }

  async function handleStartRenewal() {
    if (!canStartRenewal || renewalBusy) return;
    const input = {
      trigger: "renewal" as const,
      dueDays: overview?.settings.dueDays ?? activeRound?.dueDays ?? null,
      renewalIntervalMonths: overview?.settings.renewalIntervalMonths ?? null,
    };
    const key = JSON.stringify([policy.id, input]);
    if (renewalRequestRef.current?.key !== key) {
      renewalRequestRef.current = { key, id: createRequestId() };
    }
    const { id: requestId } = renewalRequestRef.current;

    renewalAbort.current?.abort();
    const controller = new AbortController();
    renewalAbort.current = controller;
    setRenewalBusy(true);
    setRenewalError("");
    try {
      const created = await createPolicyDistributionRound(
        access,
        policy.id,
        input,
        requestId,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      renewalRequestRef.current = undefined;
      setRenewalBusy(false);
      setConfirmRenewal(false);
      toast.done(`Started renewal round ${created.round.roundNumber} for revision ${created.round.revision}.`);
      setSelectedRoundId(created.round.id);
      setLoadedRound({
        key: { roundId: created.round.id, statusFilter: "all", searchQuery: "" },
        page: 1,
        cursors: [null],
        historyPage: 1,
        historyCursors: [null],
        detail: created,
      });
      loadOverview();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      setRenewalBusy(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "policy_distribution_due_date_required") {
        setRenewalError("Set a due window in Distribution settings before starting a renewal round.");
      } else if (code === "policy_audience_required") {
        setRenewalError("No active audience rules are configured. Use Assign in the header to choose recipients.");
      } else if (code === "request_id_reused") {
        renewalRequestRef.current = undefined;
        setRenewalError("This request conflicted with a prior renewal attempt. Try again.");
      } else {
        setRenewalError("Could not start a renewal round. Try again.");
      }
    } finally {
      if (renewalAbort.current === controller) renewalAbort.current = null;
    }
  }

  async function handleExcludeSubmit() {
    if (!excludeTarget || excludeBusy) return;
    const trimmed = excludeReason.trim();
    if (!trimmed) {
      setExcludeFieldError("Enter a reason for excluding this person.");
      return;
    }
    const input = {
      personId: excludeTarget.personId,
      policyId: policy.id,
      reason: trimmed,
    };
    const key = JSON.stringify(input);
    if (excludeRequestRef.current?.key !== key) {
      excludeRequestRef.current = { key, id: createRequestId() };
    }
    const { id: requestId } = excludeRequestRef.current;

    excludeAbort.current?.abort();
    const controller = new AbortController();
    excludeAbort.current = controller;
    setExcludeBusy(true);
    setExcludeFieldError("");
    setExcludeSubmitError("");
    try {
      await createDirectoryExclusion(
        access,
        input,
        requestId,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      excludeRequestRef.current = undefined;
      setExcludeBusy(false);
      const name = excludeTarget.displayName;
      setExcludeTarget(null);
      setExcludeReason("");
      toast.done(`Excluded ${name} from this policy.`);
      loadOverview();
      if (activeRound) loadRound(activeRound.id);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      setExcludeBusy(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "policy_exclusion_already_active") {
        setExcludeSubmitError("An active exclusion already exists for this person on this policy.");
      } else if (code === "request_id_reused") {
        excludeRequestRef.current = undefined;
        setExcludeSubmitError("This request conflicted with a prior exclusion. Review the reason and try again.");
      } else {
        setExcludeSubmitError("Could not record the exclusion. Try again.");
      }
    } finally {
      if (excludeAbort.current === controller) excludeAbort.current = null;
    }
  }

  function openAddRecipientsDialog() {
    sectionMenuRef.current?.focus();
    dialogOpenerRef.current = sectionMenuRef.current;
    setAddPersonIds([]);
    setAddDueOn(undefined);
    setAddDueDateRejected(false);
    setAddError("");
    setAddRecipientsOpen(true);
  }

  async function handleAddRecipientsSubmit() {
    if (!activeRound || addBusy || addPersonIds.length === 0 || addDueDateRejected) return;
    const input = {
      personIds: addPersonIds,
      dueOn: addDueOn ?? null,
    };
    const key = JSON.stringify([policy.id, activeRound.id, [...addPersonIds].sort(), input.dueOn]);
    if (addRequestRef.current?.key !== key) {
      addRequestRef.current = { key, id: createRequestId() };
    }
    const { id: requestId } = addRequestRef.current;

    addAbort.current?.abort();
    const controller = new AbortController();
    addAbort.current = controller;
    setAddBusy(true);
    setAddError("");
    try {
      const updated = await addPolicyRoundRecipients(
        access,
        policy.id,
        activeRound.id,
        input,
        requestId,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      addRequestRef.current = undefined;
      setAddBusy(false);
      setAddRecipientsOpen(false);
      applyRoundMutationDetail(updated);
      toast.done(`Added ${addPersonIds.length} ${addPersonIds.length === 1 ? "person" : "people"} to round ${activeRound.roundNumber}.`);
      loadOverview();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      setAddBusy(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        setAddRecipientsOpen(false);
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") {
        addRequestRef.current = undefined;
        setAddError("This request conflicted with a prior submission. Review your selections and try again.");
      } else {
        setAddError("Could not add recipients to this round. Try again.");
      }
    } finally {
      if (addAbort.current === controller) addAbort.current = null;
    }
  }

  const menuItems: DropdownMenuOption[] = [];
  if (activeRound && !isLegacyView) {
    menuItems.push(
      { label: "Export CSV", isDisabled: exporting, onClick: () => void handleExport("csv") },
      { label: "Export JSON", isDisabled: exporting, onClick: () => void handleExport("json") },
    );
    if (canManage && !isRoundClosed && !retired) {
      menuItems.push({ label: "Add recipients to round", onClick: openAddRecipientsDialog });
    }
  }

  const showSendReminders = Boolean(canManage && activeRound && !isLegacyView && !isRoundClosed && !retired);
  const regionActions =
    showSendReminders || canStartRenewal ? (
      <>
        {showSendReminders && (
          <Button
            label="Send reminders"
            variant="secondary"
            isLoading={reminding}
            onClick={() => void handleRemind()}
          />
        )}
        {canStartRenewal && (
          <Button
            ref={renewalButtonRef}
            label="Start renewal round"
            variant="secondary"
            onClick={(event) => {
              event.currentTarget.focus();
              dialogOpenerRef.current = event.currentTarget;
              setRenewalError("");
              setConfirmRenewal(true);
            }}
          />
        )}
      </>
    ) : undefined;

  const recipientRowMenu = (recipient: PolicyDistributionRecipient) => {
    const canAct =
      !isRoundClosed &&
      !retired &&
      (recipient.state === "pending" || recipient.state === "overdue");
    if (!canAct) {
      return (
        <Text color="secondary">
          {recipient.state === "acknowledged" ? "Recorded" : "Closed"}
        </Text>
      );
    }
    return (
      <MoreMenu
        ref={bindRowMenuRef(recipient.id)}
        label={`Actions for ${recipient.displayName}`}
        alignment="end"
        items={[
          {
            label: "Reassign / change due date",
            onClick: () => {
              const trigger = rowMenuRefs.current.get(recipient.id) ?? null;
              trigger?.focus();
              dialogOpenerRef.current = trigger;
              setReassignTarget(recipient);
            },
          },
          {
            label: "Send reminder",
            isDisabled: reminding,
            onClick: () => void handleRemind([recipient.id]),
          },
          {
            label: "Exclude with reason",
            variant: "destructive",
            onClick: () => {
              const trigger = rowMenuRefs.current.get(recipient.id) ?? null;
              trigger?.focus();
              dialogOpenerRef.current = trigger;
              setExcludeReason("");
              setExcludeFieldError("");
              setExcludeSubmitError("");
              setExcludeTarget(recipient);
            },
          },
        ]}
      />
    );
  };

  const recipientWideColumns: TableColumn<PolicyDistributionRecipient>[] = [
    {
      key: "person",
      header: "Person",
      width: proportional(2.5, { minWidth: 224 }),
      renderCell: (recipient) => (
        <Person
          person={{ id: recipient.memberId ?? recipient.personId, displayName: recipient.displayName }}
          secondary={recipient.email ?? undefined}
        />
      ),
    },
    {
      key: "source",
      header: "Source",
      width: proportional(1.0, { minWidth: 100 }),
      renderCell: (recipient) => (
        <Text>
          {recipient.sourceKind === "group" && recipient.sourceGroupName
            ? `Group: ${recipient.sourceGroupName}`
            : "Direct"}
        </Text>
      ),
    },
    {
      key: "status",
      header: "Status",
      width: proportional(1.45, { minWidth: 136 }),
      renderCell: (recipient) => <RecipientStatusCell recipient={recipient} />,
    },
    {
      key: "detail",
      header: "Due / Recorded",
      width: proportional(1.55, { minWidth: 144 }),
      renderCell: (recipient) => <RecipientDetailCell recipient={recipient} />,
    },
    ...(canManage
      ? [
          {
            key: "actions",
            header: "Actions",
            width: pixel(108),
            renderCell: recipientRowMenu,
          },
        ]
      : []),
  ];

  const recipientNarrowColumns: TableColumn<PolicyDistributionRecipient>[] = [
    {
      key: "recipient",
      header: "Recipient",
      width: proportional(1),
      renderCell: (recipient) => (
        <InlineRow justify="between" vAlign="start" wrap="nowrap" fill="start">
          <ItemLines
            lead={
              <Person
                person={{ id: recipient.memberId ?? recipient.personId, displayName: recipient.displayName }}
                secondary={recipient.email ?? undefined}
              />
            }
            supporting={
              <InlineFacts
                tone="body"
                items={[
                  recipient.sourceKind === "group" && recipient.sourceGroupName
                    ? `Group: ${recipient.sourceGroupName}`
                    : "Direct",
                  <RecipientStatusCell key="status" recipient={recipient} />,
                ]}
              />
            }
            body={<RecipientDetailCell recipient={recipient} />}
          />
          {canManage && recipientRowMenu(recipient)}
        </InlineRow>
      ),
    },
  ];

  const eventWideColumns: TableColumn<PolicyDistributionEvent>[] = [
    {
      key: "kind",
      header: "Event",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (event) => <Text weight="semibold">{EVENT_LABELS[event.kind]}</Text>,
    },
    {
      key: "detail",
      header: "Detail",
      width: proportional(2.4, { minWidth: 0 }),
      renderCell: (event) => <Text color="secondary">{event.detail ?? "—"}</Text>,
    },
    {
      key: "actor",
      header: "Recorded by",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (event) =>
        event.actor ? (
          <Person person={event.actor} size="supporting" />
        ) : (
          <Text type="supporting" color="secondary">System</Text>
        ),
    },
    {
      key: "recordedAt",
      header: "Recorded",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (event) => (
        <Text type="supporting" color="secondary">
          <DateText value={event.recordedAt} withTime />
        </Text>
      ),
    },
  ];

  const eventNarrowColumns: TableColumn<PolicyDistributionEvent>[] = [
    {
      key: "event",
      header: "Event",
      width: proportional(1),
      renderCell: (event) => (
        <ItemLines
          lead={EVENT_LABELS[event.kind]}
          supporting={
            <InlineFacts
              items={[
                event.actor ? event.actor.displayName : "System",
                <DateText key="time" value={event.recordedAt} withTime />,
              ]}
            />
          }
          body={event.detail ? <Text color="secondary">{event.detail}</Text> : undefined}
        />
      ),
    },
  ];

  const legacyWideColumns: TableColumn<Assignment>[] = [
    {
      key: "recipient",
      header: "Person",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (item) => <MemberPerson person={item.recipient} />,
    },
    {
      key: "source",
      header: "Source",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: () => <Text color="secondary">Direct</Text>,
    },
    {
      key: "status",
      header: "Status",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (item) => {
        if (!item.active && !item.acknowledgedAt) {
          return <LifecycleText kind="policy_acknowledgement" state="not_required" />;
        }
        return (
          <LifecycleText
            kind="policy_acknowledgement"
            state={item.acknowledgedAt ? "acknowledged" : "pending"}
          />
        );
      },
    },
    {
      key: "dates",
      header: "Recorded",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (item) => (
        <ItemLines
          lead={
            item.acknowledgedAt ? (
              <Text>
                Acknowledged <DateText value={item.acknowledgedAt} withTime />
              </Text>
            ) : (
              <Text color="secondary">
                Assigned <DateText value={item.assignedAt} withTime />
              </Text>
            )
          }
          supporting={
            item.acknowledgedAt ? (
              <Text type="supporting" color="secondary">
                Assigned <DateText value={item.assignedAt} />
              </Text>
            ) : undefined
          }
        />
      ),
    },
  ];

  const legacyNarrowColumns: TableColumn<Assignment>[] = [
    {
      key: "recipient",
      header: "Assignment",
      width: proportional(1),
      renderCell: (item) => (
        <ItemLines
          lead={<MemberPerson person={item.recipient} />}
          supporting={
            <InlineFacts
              tone="body"
              items={[
                "Direct",
                !item.active && !item.acknowledgedAt ? (
                  <LifecycleText key="status" kind="policy_acknowledgement" state="not_required" />
                ) : (
                  <LifecycleText
                    key="status"
                    kind="policy_acknowledgement"
                    state={item.acknowledgedAt ? "acknowledged" : "pending"}
                  />
                ),
              ]}
            />
          }
          body={
            item.acknowledgedAt ? (
              <Text type="supporting" color="secondary">
                Acknowledged <DateText value={item.acknowledgedAt} withTime />
              </Text>
            ) : (
              <Text type="supporting" color="secondary">
                Assigned <DateText value={item.assignedAt} withTime />
              </Text>
            )
          }
        />
      ),
    },
  ];

  const addCandidateOptions = useMemo(() => {
    const existing = new Set(
      (matchingRoundDetail?.recipients ?? [])
        .filter((recipient) => recipient.state !== "not_required")
        .map((recipient) => recipient.personId),
    );
    const options: Array<{ value: string; label: string }> = [];
    const seen = new Set<string>();
    for (const person of addPeoplePicker.people) {
      if (existing.has(person.id)) continue;
      seen.add(person.id);
      options.push({
        value: person.id,
        label: person.email ? `${person.displayName} (${person.email})` : person.displayName,
      });
    }
    for (const personId of addPersonIds) {
      if (seen.has(personId) || existing.has(personId)) continue;
      seen.add(personId);
      const known = addPeoplePicker.knownById.get(personId);
      options.push({
        value: personId,
        label: known
          ? (known.email ? `${known.displayName} (${known.email})` : known.displayName)
          : `Person ${personId}`,
      });
    }
    return options;
  }, [addPeoplePicker.knownById, addPeoplePicker.people, addPersonIds, matchingRoundDetail?.recipients]);

  const showAddPeopleServerSearch =
    addPeoplePicker.hasMultiplePages || addPeoplePicker.hasMore || addPeoplePicker.searchQuery.length > 0;

  const hasAnyHistory = Boolean(
    overview && (overview.rounds.length > 0 || overview.legacyAssignmentsCount > 0),
  );

  return (
    <>
      <Region
        title="Distribution"
        headingId="policy-acknowledgements-heading"
        actions={regionActions}
        menu={
          menuItems.length > 0 ? (
            <MoreMenu ref={sectionMenuRef} label="More acknowledgement actions" alignment="end" items={menuItems} />
          ) : undefined
        }
      >
        {overviewStatus === "loading" && !overview && (
          <RegionSkeleton label="Loading policy acknowledgements" rows={4} />
        )}

        {overviewStatus === "error" && (
          <PageFailure
            kind="load"
            title="Could not load policy distribution rounds."
            onRetry={loadOverview}
          />
        )}

        {overview && renewalDue && canStartRenewal && (
          <Banner
            status="warning"
            role="status"
            title="Periodic acknowledgement renewal is due"
            description={
              overview.renewalDueOn
                ? `The configured renewal date (${formatDate(overview.renewalDueOn)}) has arrived. Start a renewal round to request fresh acknowledgements without altering earlier records.`
                : "Start a renewal round to request fresh acknowledgements without altering earlier records."
            }
            endContent={
              <Button
                label="Start renewal round"
                variant="secondary"
                onClick={(event) => {
                  event.currentTarget.focus();
                  dialogOpenerRef.current = event.currentTarget;
                  setRenewalError("");
                  setConfirmRenewal(true);
                }}
              />
            }
          />
        )}

        {overview && !hasAnyHistory && (
          <EmptyState
            title="No distribution rounds yet"
            headingLevel={3}
            isCompact
            description={
              inForceRevision && !retired
                ? canManage
                  ? "Use Assign in the header to distribute this policy version to groups or people."
                  : "No distribution rounds have been started for this policy yet."
                : "Acknowledgements open once a revision is approved with an effective date."
            }
          />
        )}

        {overview && hasAnyHistory && (
          <ContentStack>
            {!isLegacyView && activeRound && counts && (
              <Facts
                placement="page"
                aria-label="Round acknowledgement summary"
                items={[
                  {
                    label: "Acknowledged",
                    value: (
                      <Text as="span" hasTabularNumbers>
                        {counts.acknowledged} of {counts.requiredTotal}
                      </Text>
                    ),
                  },
                  {
                    label: "Overdue",
                    value:
                      counts.overdue > 0 ? (
                        roundDueInPast ? (
                          <TightStack>
                            <DueText date={activeRound.dueOn} state="overdue" />
                            <Text type="supporting" color="secondary" hasTabularNumbers>
                              {counts.overdue} {counts.overdue === 1 ? "recipient" : "recipients"}
                            </Text>
                          </TightStack>
                        ) : (
                          <Text as="span" hasTabularNumbers>
                            {counts.overdue} {counts.overdue === 1 ? "recipient" : "recipients"}
                          </Text>
                        )
                      ) : (
                        <Text as="span" hasTabularNumbers>
                          0
                        </Text>
                      ),
                  },
                  {
                    label: "Excluded / Not required",
                    value: (
                      <Text as="span" hasTabularNumbers>
                        {counts.excluded} excluded · {counts.notRequired} not required
                      </Text>
                    ),
                  },
                  ...(roundDueFact ? [roundDueFact] : []),
                ]}
              />
            )}

            {isLegacyView && (
              <Facts
                placement="page"
                aria-label="Direct acknowledgement summary"
                items={[
                  {
                    label: "Acknowledged",
                    value: (
                      <Text as="span" hasTabularNumbers>
                        {overview.legacyAcknowledgedCount} of {overview.legacyAssignmentsCount}
                      </Text>
                    ),
                  },
                ]}
              />
            )}

            <FilterBar
              label="Filter acknowledgements"
              count={
                !isLegacyView && matchingRoundDetail && roundStatus !== "error"
                  ? `${matchingRoundDetail.recipients.length} ${matchingRoundDetail.recipients.length === 1 ? "recipient" : "recipients"}`
                  : undefined
              }
              endContent={
                overview.nextBefore !== null ? (
                  <Button
                    label="Load older rounds"
                    variant="secondary"
                    isLoading={loadingOlderRounds}
                    onClick={() => void loadOlderRounds()}
                  />
                ) : undefined
              }
            >
              {roundSelectorOptions.length > 0 && (
                <FilterSelector
                  label="Distribution round"
                  isScope
                  isLabelHidden
                  options={roundSelectorOptions}
                  value={selectedRoundId ?? undefined}
                  onChange={(value) => setSelectedRoundId(value)}
                />
              )}
              {!isLegacyView && (
                <>
                  <FilterSelector
                    label="Status"
                    isLabelHidden
                    options={STATUS_FILTER_OPTIONS}
                    value={statusFilter}
                    defaultValue="all"
                    onChange={(value) => {
                      const next = value as StatusFilter;
                      setStatusFilter(next);
                      onStatusChange?.(next === "all" ? undefined : next);
                    }}
                  />
                  <TextInput
                    label="Search recipients"
                    isLabelHidden
                    type="search"
                    startIcon="search"
                    placeholder="Search recipients"
                    value={searchQuery}
                    onChange={setSearchQuery}
                  />
                </>
              )}
            </FilterBar>

            {!isLegacyView && roundStatus === "loading" && !matchingRoundDetail && (
              <RegionSkeleton label="Loading recipients" rows={4} />
            )}

            {!isLegacyView && roundStatus === "error" && selectedRoundId && (
              <PageFailure
                kind="load"
                title="Could not load recipients for this round."
                onRetry={() => loadRound(selectedRoundId)}
              />
            )}

            {!isLegacyView && matchingRoundDetail && roundStatus !== "error" && (
              <>
                {matchingRoundDetail.recipients.length === 0 ? (
                  <EmptyState
                    isCompact
                    headingLevel={3}
                    title="No recipients match"
                    description={
                      statusFilter !== "all" || searchQuery.trim()
                        ? "Clear the status filter or search query to see all recipients in this round."
                        : "No recipients were recorded in this round."
                    }
                    actions={
                      statusFilter !== "all" || searchQuery.trim() ? (
                        <Button
                          label="Clear filters"
                          variant="secondary"
                          onClick={() => {
                            setStatusFilter("all");
                            setSearchQuery("");
                            onStatusChange?.(undefined);
                          }}
                        />
                      ) : undefined
                    }
                  />
                ) : (
                  <RegisterTable
                    kind="records"
                    aria-label="Policy acknowledgement recipients"
                    data={matchingRoundDetail.recipients}
                    idKey="id"
                    emptyState={false}
                    columns={recipientWideColumns}
                    narrowColumns={recipientNarrowColumns}
                    pagination={
                      <RecordPages
                        label="Recipient pages"
                        page={recipientPage}
                        hasMore={Boolean(matchingRoundDetail.nextBefore)}
                        pageSize={REGISTER_PAGE_SIZE}
                        itemCount={matchingRoundDetail.recipients.length}
                        isDisabled={!canPageRecipients}
                        onChange={goToRecipientsPage}
                        failure={
                          recipientsPageFailed && roundPageFailure
                            ? {
                                title: "Could not load this page of recipients.",
                                onRetry: () => loadRound(roundPageFailure.roundId, roundPageFailure.options),
                              }
                            : undefined
                        }
                      />
                    }
                  />
                )}
              </>
            )}

            {isLegacyView && legacyStatus === "loading" && legacyAssignments.length === 0 && (
              <RegionSkeleton label="Loading direct assignments" rows={3} />
            )}
            {isLegacyView && legacyStatus === "error" && (
              <PageFailure
                kind="load"
                title="Could not load direct assignments."
                onRetry={() => loadLegacy(null)}
              />
            )}
            {isLegacyView && legacyStatus === "ready" && (
              <RegisterTable
                kind="records"
                aria-label="Direct policy acknowledgement assignments"
                data={legacyAssignments}
                idKey="id"
                emptyState={false}
                columns={legacyWideColumns}
                narrowColumns={legacyNarrowColumns}
                pagination={
                  <RecordPages
                    label="Direct assignment pages"
                    page={legacyPage}
                    hasMore={legacyNextBefore !== null}
                    pageSize={REGISTER_PAGE_SIZE}
                    itemCount={legacyAssignments.length}
                    isDisabled={pagingMore}
                    onChange={goToLegacyPage}
                    failure={
                      legacyPageFailure
                        ? {
                            title: "Could not load this page of direct assignments.",
                            onRetry: () =>
                              loadLegacy(legacyPageFailure.before, legacyPageFailure.page, legacyPageFailure.cursors, true),
                          }
                        : undefined
                    }
                  />
                }
              />
            )}
          </ContentStack>
        )}
      </Region>

      {!isLegacyView &&
        matchingRoundDetail &&
        roundStatus !== "error" &&
        (matchingRoundDetail.snapshotHistory.length > 0 || matchingRoundDetail.snapshotHistoryTotal > 0) && (
        <Region
          title={
            matchingRoundDetail.snapshotHistoryTotal > 0
              ? `Round history (${matchingRoundDetail.snapshotHistoryTotal})`
              : "Round history"
          }
          headingId="policy-snapshot-history-heading"
        >
          <RegisterTable
            kind="log"
            aria-label="Round history"
            data={matchingRoundDetail.snapshotHistory}
            idKey="id"
            emptyState={false}
            columns={eventWideColumns}
            narrowColumns={eventNarrowColumns}
            pagination={
              <RecordPages
                label="Round history pages"
                page={historyPage}
                hasMore={Boolean(matchingRoundDetail.nextHistoryBefore)}
                pageSize={REGISTER_PAGE_SIZE}
                itemCount={matchingRoundDetail.snapshotHistory.length}
                isDisabled={!canPageHistory}
                onChange={goToHistoryPage}
                failure={
                  historyPageFailed && roundPageFailure
                    ? {
                        title: "Could not load this page of round history.",
                        onRetry: () => loadRound(roundPageFailure.roundId, roundPageFailure.options),
                      }
                    : undefined
                }
              />
            }
          />
        </Region>
      )}

      {canManage && (
        <>
          <OverlayPresence value={activeReassign}>
            {(active) => (
              <ReassignRecipientDialog
                access={access}
                policyId={policy.id}
                roundId={active.roundId}
                recipient={active.recipient}
                isOpen
                onClose={() => setReassignTarget(null)}
                onSaved={(updated) => {
                  applyRoundMutationDetail(updated);
                  loadOverview();
                }}
                onScopeError={onScopeError}
              />
            )}
          </OverlayPresence>

          <ReasonDialog
            title={excludeTarget ? `Exclude ${excludeTarget.displayName}?` : "Exclude person?"}
            subtitle={policy.title}
            consequence="Marks this person's open entry on this policy as excluded with the recorded reason and omits them from overdue counts. Recorded acknowledgements are never altered."
            reasonLabel="Exclusion reason"
            reasonPlaceholder="For example Contractor outside policy scope"
            reasonValue={excludeReason}
            onReasonChange={(value) => {
              setExcludeReason(value);
              setExcludeFieldError("");
              setExcludeSubmitError("");
            }}
            reasonError={excludeFieldError || undefined}
            actionLabel="Exclude person"
            actionVariant="destructive"
            isOpen={excludeTarget !== null}
            isSubmitting={excludeBusy}
            isSubmitDisabled={!excludeReason.trim()}
            error={excludeSubmitError || undefined}
            onClose={() => {
              if (!excludeBusy) {
                excludeAbort.current?.abort();
                setExcludeTarget(null);
              }
            }}
            onSubmit={() => void handleExcludeSubmit()}
          />

          <ConfirmDialog
            isOpen={confirmRenewal}
            title={`Start renewal round for ${policy.title}?`}
            description="Opens a fresh pending acknowledgement round on the in-force revision for the current audience. Previously recorded acknowledgements stay intact."
            actionLabel="Start renewal round"
            actionVariant="primary"
            isBusy={renewalBusy}
            error={renewalError || undefined}
            onClose={() => {
              if (!renewalBusy) {
                renewalAbort.current?.abort();
                setConfirmRenewal(false);
                setRenewalError("");
              }
            }}
            onConfirm={() => void handleStartRenewal()}
          />

          <FormDialog
            title={activeRound ? `Add recipients to round ${activeRound.roundNumber}` : "Add recipients"}
            subtitle={policy.title}
            isOpen={addRecipientsOpen && Boolean(activeRound)}
            onClose={() => {
              if (!addBusy) {
                addAbort.current?.abort();
                setAddRecipientsOpen(false);
              }
            }}
            onSubmit={() => void handleAddRecipientsSubmit()}
            submitLabel="Add recipients"
            isSubmitting={addBusy}
            isSubmitDisabled={!addPeoplePicker.hasLoaded && addPeoplePicker.loading}
            disabledReason={
              addPersonIds.length === 0
                ? "Select at least one person to add."
                : addDueDateRejected
                  ? "Enter a valid UTC due date, or leave it empty."
                  : undefined
            }
            error={addError || undefined}
          >
            <TightStack>
              {showAddPeopleServerSearch && (
                <TextInput
                  label="Search directory people"
                  isOptional
                  type="search"
                  startIcon="search"
                  hasClear
                  placeholder="Search directory by name, email, or department"
                  value={addPeoplePicker.searchQuery}
                  isDisabled={addBusy}
                  onChange={addPeoplePicker.setSearchQuery}
                />
              )}
              <MultiSelector
                triggerDisplay="labels"
                label="People"
                placeholder={!addPeoplePicker.hasLoaded && addPeoplePicker.loading ? "Loading people" : "Select people"}
                options={addCandidateOptions}
                value={addPersonIds}
                onChange={setAddPersonIds}
                hasSearch
                searchPlaceholder="Search active people"
                hasClear
                emptyText={
                  addPeoplePicker.hasMore
                    ? "Loaded people are already in this round. Search or load more people."
                    : "All active people are already in this round"
                }
                isLoading={addPeoplePicker.loading}
                isDisabled={addBusy}
              />
              {addPeoplePicker.error && (
                <PageFailure
                  kind="load"
                  title={addPeoplePicker.error}
                  onRetry={addPeoplePicker.retry}
                />
              )}
              {addPeoplePicker.hasMore && (
                <Actions>
                  <Button
                    type="button"
                    label="Load more people"
                    variant="ghost"
                    isLoading={addPeoplePicker.loadingMore}
                    isDisabled={addBusy}
                    onClick={addPeoplePicker.loadMore}
                  />
                </Actions>
              )}
            </TightStack>
            <DateField
              label="Due date (UTC)"
              isOptional
              description="Leave empty to use the round's due window from today."
              presentation="popover"
              value={addDueOn}
              isDisabled={addBusy}
              onChange={setAddDueOn}
              onEntryErrorChange={(entry) => setAddDueDateRejected(entry !== null)}
            />
          </FormDialog>
        </>
      )}
    </>
  );
}
