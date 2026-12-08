import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import {
  Actions,
  ContentStack,
  Facts,
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog, FormDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import ReassignRecipientDialog from "./ReassignRecipientDialog";
import {
  addPolicyRoundRecipients,
  createDirectoryExclusion,
  createPolicyDistributionRound,
  exportPolicyDistributionRound,
  getPolicyDistribution,
  getPolicyDistributionRound,
  listAllActiveAudiencePeople,
  listPolicyAssignments,
  remindPolicyRound,
  type Assignment,
  type PolicyDirectoryPerson,
  type PolicyDistributionEvent,
  type PolicyDistributionEventKind,
  type PolicyDistributionOverview,
  type PolicyDistributionRecipient,
  type PolicyDistributionRoundDetail,
  type PolicyDistributionRoundSummary,
  type PolicyDistributionTrigger,
} from "./transport";

type StatusFilter = "all" | PolicyRecipientState;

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
            <Identifier value={recipient.acknowledgedRevisionDigest} label="acknowledged version digest" />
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
  onStatusChange,
  onOpenSettings,
  onOpenDirectory,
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
  onStatusChange?: (status: PolicyRecipientState | undefined) => void;
  onOpenSettings: () => void;
  onOpenDirectory: () => void;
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

  const [roundDetail, setRoundDetail] = useState<PolicyDistributionRoundDetail | null>(null);
  const [roundStatus, setRoundStatus] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [pagingMore, setPagingMore] = useState(false);

  const [legacyAssignments, setLegacyAssignments] = useState<Assignment[]>([]);
  const [legacyNextBefore, setLegacyNextBefore] = useState<string | null>(null);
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
  const [addPeople, setAddPeople] = useState<PolicyDirectoryPerson[]>([]);
  const [addPeopleLoading, setAddPeopleLoading] = useState(false);
  const [addPersonIds, setAddPersonIds] = useState<string[]>([]);
  const [addDueOn, setAddDueOn] = useState<ISODateString | undefined>(undefined);
  const [addDueDateRejected, setAddDueDateRejected] = useState(false);
  const [addBusy, setAddBusy] = useState(false);
  const [addError, setAddError] = useState("");

  const overviewAbort = useRef<AbortController | null>(null);
  const roundAbort = useRef<AbortController | null>(null);
  const addPeopleAbort = useRef<AbortController | null>(null);
  const appliedPreferredRoundRef = useRef<string | undefined>(undefined);
  const onPreferredRoundAppliedRef = useRef(onPreferredRoundApplied);
  onPreferredRoundAppliedRef.current = onPreferredRoundApplied;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  useEffect(() => {
    if (!preferredRoundId) {
      appliedPreferredRoundRef.current = undefined;
    }
  }, [preferredRoundId]);

  useEffect(() => () => addPeopleAbort.current?.abort(), []);

  useEffect(() => {
    setStatusFilter(initialStatus ?? "all");
  }, [initialStatus]);

  const loadOverview = useCallback(() => {
    overviewAbort.current?.abort();
    const controller = new AbortController();
    overviewAbort.current = controller;
    setOverviewStatus("loading");

    void getPolicyDistribution(access, policy.id, withRequestTimeout(controller.signal)).then(
      (data) => {
        if (controller.signal.aborted) return;
        setOverview(data);
        setOverviewStatus("ready");
        const shouldApplyPreferred =
          Boolean(preferredRoundId) &&
          preferredRoundId !== appliedPreferredRoundRef.current &&
          data.rounds.some((round) => round.id === preferredRoundId);
        if (shouldApplyPreferred && preferredRoundId) {
          appliedPreferredRoundRef.current = preferredRoundId;
          onPreferredRoundAppliedRef.current?.();
        }
        setSelectedRoundId((current) => {
          if (shouldApplyPreferred && preferredRoundId) return preferredRoundId;
          if (current === LEGACY_ROUND_VALUE && data.legacyAssignmentsCount > 0) return current;
          if (current && data.rounds.some((round) => round.id === current)) return current;
          if (data.latestOpenRoundId) return data.latestOpenRoundId;
          if (data.rounds[0]) return data.rounds[0].id;
          if (data.legacyAssignmentsCount > 0) return LEGACY_ROUND_VALUE;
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
    return () => overviewAbort.current?.abort();
  }, [loadOverview, refreshKey]);

  const loadRound = useCallback(
    (roundId: string, before: string | null = null) => {
      roundAbort.current?.abort();
      const controller = new AbortController();
      roundAbort.current = controller;
      if (before) setPagingMore(true);
      else setRoundStatus("loading");

      void getPolicyDistributionRound(
        access,
        policy.id,
        roundId,
        {
          status: statusFilter === "all" ? undefined : statusFilter,
          q: searchQuery.trim() || undefined,
          before,
        },
        withRequestTimeout(controller.signal),
      ).then(
        (detail) => {
          if (controller.signal.aborted) return;
          setRoundDetail((previous) =>
            before && previous && previous.round.id === detail.round.id
              ? {
                  ...detail,
                  recipients: [...previous.recipients, ...detail.recipients],
                }
              : detail,
          );
          setRoundStatus("ready");
          setPagingMore(false);
        },
        (failure: unknown) => {
          if (controller.signal.aborted) return;
          setPagingMore(false);
          if (isScopeFailure(failure)) {
            onScopeErrorRef.current(failure);
            return;
          }
          if (!before) setRoundStatus("error");
          else toast.failed("Could not load more recipients.");
        },
      );
    },
    [access, policy.id, searchQuery, statusFilter, toast],
  );

  const loadLegacy = useCallback(
    (before: string | null = null) => {
      if (!lastPublishedRevision) return;
      roundAbort.current?.abort();
      const controller = new AbortController();
      roundAbort.current = controller;
      if (before) setPagingMore(true);
      else setLegacyStatus("loading");

      void listPolicyAssignments(access, lastPublishedRevision, before, withRequestTimeout(controller.signal)).then(
        (page) => {
          if (controller.signal.aborted) return;
          setLegacyAssignments((previous) => (before ? [...previous, ...page.items] : page.items));
          setLegacyNextBefore(page.nextBefore);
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
          if (!before) setLegacyStatus("error");
          else toast.failed("Could not load older legacy assignments.");
        },
      );
    },
    [access, lastPublishedRevision, toast],
  );

  useEffect(() => {
    if (overviewStatus !== "ready" || !selectedRoundId) return undefined;
    if (selectedRoundId === LEGACY_ROUND_VALUE) {
      loadLegacy(null);
    } else {
      loadRound(selectedRoundId, null);
    }
    return () => roundAbort.current?.abort();
  }, [loadLegacy, loadRound, overviewStatus, selectedRoundId]);

  const selectedRoundSummary = useMemo(
    () => (overview && selectedRoundId ? overview.rounds.find((round) => round.id === selectedRoundId) ?? null : null),
    [overview, selectedRoundId],
  );
  const matchingRoundDetail =
    roundDetail && selectedRoundId && roundDetail.round.id === selectedRoundId ? roundDetail : null;
  const activeRound = matchingRoundDetail?.round ?? selectedRoundSummary;
  const isLegacyView = selectedRoundId === LEGACY_ROUND_VALUE;
  const isRoundClosed = Boolean(activeRound?.closedAt);

  const roundSelectorOptions = useMemo(() => {
    const items = (overview?.rounds ?? []).map((round) => ({
      value: round.id,
      label: roundLabel(round),
    }));
    if (overview && overview.legacyAssignmentsCount > 0) {
      items.push({
        value: LEGACY_ROUND_VALUE,
        label: `Legacy assignments (${overview.legacyAssignmentsCount})`,
      });
    }
    return items;
  }, [overview]);

  const counts: PolicyRosterCounts | null = matchingRoundDetail?.counts ?? selectedRoundSummary?.counts ?? null;
  const roundDueInPast = Boolean(activeRound && activeRound.dueOn < todayUtcIso());

  const renewalDue = Boolean(overview?.rounds[0]?.renewalDue);
  const hasSavedAudience = Boolean(
    overview && (overview.audienceRules.groups.length > 0 || overview.audienceRules.people.length > 0),
  );
  const canStartRenewal = Boolean(inForceRevision && !retired && overview && (overview.rounds.length > 0 || hasSavedAudience));

  async function handleRemind(recipientIds?: string[]) {
    if (!activeRound || reminding || isRoundClosed) return;
    setReminding(true);
    const controller = new AbortController();
    try {
      const response = await remindPolicyRound(
        access,
        policy.id,
        activeRound.id,
        recipientIds,
        createRequestId(),
        withRequestTimeout(controller.signal),
      );
      toast.done(
        reminderSummaryMessage(
          response.remindedCount,
          response.alreadyRemindedTodayCount,
          response.suppressedCount,
          response.skippedClosedCount,
        ),
      );
      loadRound(activeRound.id, null);
    } catch (failure: unknown) {
      if (isScopeFailure(failure)) {
        onScopeError(failure);
        return;
      }
      toast.failed("Could not send reminders. Try again.");
    } finally {
      setReminding(false);
    }
  }

  async function handleExport(format: "csv" | "json") {
    if (!activeRound || exporting) return;
    setExporting(true);
    const controller = new AbortController();
    try {
      const exported = await exportPolicyDistributionRound(
        access,
        policy.id,
        activeRound.id,
        format,
        withRequestTimeout(controller.signal),
      );
      triggerBlobDownload(exported.blob, exported.filename);
      toast.done(`Exported round ${activeRound.roundNumber} as ${format.toUpperCase()}.`);
    } catch (failure: unknown) {
      if (isScopeFailure(failure)) {
        onScopeError(failure);
        return;
      }
      toast.failed(`Could not export round ${activeRound.roundNumber} as ${format.toUpperCase()}.`);
    } finally {
      setExporting(false);
    }
  }

  async function handleStartRenewal() {
    if (!canStartRenewal || renewalBusy) return;
    setRenewalBusy(true);
    setRenewalError("");
    const controller = new AbortController();
    try {
      const created = await createPolicyDistributionRound(
        access,
        policy.id,
        {
          trigger: "renewal",
          dueDays: overview?.settings.dueDays ?? activeRound?.dueDays ?? null,
          renewalIntervalMonths: overview?.settings.renewalIntervalMonths ?? null,
        },
        createRequestId(),
        withRequestTimeout(controller.signal),
      );
      setRenewalBusy(false);
      setConfirmRenewal(false);
      toast.done(`Started renewal round ${created.round.roundNumber} for revision ${created.round.revision}.`);
      setSelectedRoundId(created.round.id);
      setRoundDetail(created);
      loadOverview();
    } catch (failure: unknown) {
      setRenewalBusy(false);
      if (isScopeFailure(failure)) {
        onScopeError(failure);
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "policy_distribution_due_date_required") {
        setRenewalError("Set a due window in Distribution settings before starting a renewal round.");
      } else if (code === "policy_audience_required") {
        setRenewalError("No active audience rules are configured. Use Assign in the header to choose recipients.");
      } else {
        setRenewalError("Could not start a renewal round. Try again.");
      }
    }
  }

  async function handleExcludeSubmit() {
    if (!excludeTarget || excludeBusy) return;
    const trimmed = excludeReason.trim();
    if (!trimmed) {
      setExcludeFieldError("Enter a reason for excluding this person.");
      return;
    }
    setExcludeBusy(true);
    setExcludeFieldError("");
    setExcludeSubmitError("");
    const controller = new AbortController();
    try {
      await createDirectoryExclusion(
        access,
        {
          personId: excludeTarget.personId,
          policyId: policy.id,
          reason: trimmed,
        },
        createRequestId(),
        withRequestTimeout(controller.signal),
      );
      setExcludeBusy(false);
      const name = excludeTarget.displayName;
      setExcludeTarget(null);
      setExcludeReason("");
      toast.done(`Excluded ${name} from this policy.`);
      loadOverview();
      if (activeRound) loadRound(activeRound.id, null);
    } catch (failure: unknown) {
      setExcludeBusy(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "policy_exclusion_already_active") {
        setExcludeSubmitError("An active exclusion already exists for this person on this policy.");
      } else {
        setExcludeSubmitError("Could not record the exclusion. Try again.");
      }
    }
  }

  function openAddRecipientsDialog() {
    addPeopleAbort.current?.abort();
    const controller = new AbortController();
    addPeopleAbort.current = controller;
    setAddPersonIds([]);
    setAddDueOn(undefined);
    setAddDueDateRejected(false);
    setAddError("");
    setAddRecipientsOpen(true);
    setAddPeopleLoading(true);
    void listAllActiveAudiencePeople(access, withRequestTimeout(controller.signal)).then(
      (people) => {
        if (controller.signal.aborted) return;
        setAddPeople(people);
        setAddPeopleLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        setAddPeopleLoading(false);
        if (isScopeFailure(failure)) {
          onScopeErrorRef.current(failure);
          setAddRecipientsOpen(false);
          return;
        }
        setAddError("Could not load directory people.");
      },
    );
  }

  async function handleAddRecipientsSubmit() {
    if (!activeRound || addBusy || addPersonIds.length === 0 || addDueDateRejected) return;
    setAddBusy(true);
    setAddError("");
    const controller = new AbortController();
    try {
      const updated = await addPolicyRoundRecipients(
        access,
        policy.id,
        activeRound.id,
        {
          personIds: addPersonIds,
          dueOn: addDueOn ?? null,
        },
        createRequestId(),
        withRequestTimeout(controller.signal),
      );
      setAddBusy(false);
      addPeopleAbort.current?.abort();
      setAddRecipientsOpen(false);
      setRoundDetail(updated);
      toast.done(`Added ${addPersonIds.length} ${addPersonIds.length === 1 ? "person" : "people"} to round ${activeRound.roundNumber}.`);
      loadOverview();
    } catch (failure: unknown) {
      setAddBusy(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        setAddRecipientsOpen(false);
        return;
      }
      setAddError("Could not add recipients to this round. Try again.");
    }
  }

  const menuItems: DropdownMenuOption[] = [];
  if (activeRound && !isLegacyView) {
    menuItems.push(
      { label: "Export CSV", isDisabled: exporting, onClick: () => void handleExport("csv") },
      { label: "Export JSON", isDisabled: exporting, onClick: () => void handleExport("json") },
    );
    if (!isRoundClosed && !retired) {
      menuItems.push({ label: "Add recipients to round", onClick: openAddRecipientsDialog });
    }
  }
  menuItems.push(
    { label: "Distribution settings", onClick: onOpenSettings },
    { label: "Audience directory & exclusions", onClick: onOpenDirectory },
  );

  const regionActions = (
    <>
      {activeRound && !isLegacyView && !isRoundClosed && !retired && (
        <Button
          label="Send reminders"
          variant="secondary"
          isLoading={reminding}
          onClick={() => void handleRemind()}
        />
      )}
      {canStartRenewal && (
        <Button
          label="Start renewal round"
          variant="secondary"
          onClick={() => {
            setRenewalError("");
            setConfirmRenewal(true);
          }}
        />
      )}
    </>
  );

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
        label={`Actions for ${recipient.displayName}`}
        alignment="end"
        items={[
          {
            label: "Reassign / change due date",
            onClick: () => setReassignTarget(recipient),
          },
          {
            label: "Send reminder",
            isDisabled: reminding,
            onClick: () => void handleRemind([recipient.id]),
          },
          {
            label: "Exclude with reason",
            onClick: () => {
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
      width: proportional(2.2, { minWidth: 0 }),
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
      width: proportional(1.4, { minWidth: 0 }),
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
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (recipient) => <RecipientStatusCell recipient={recipient} />,
    },
    {
      key: "detail",
      header: "Due / Recorded",
      width: proportional(2.1, { minWidth: 0 }),
      renderCell: (recipient) => <RecipientDetailCell recipient={recipient} />,
    },
    {
      key: "actions",
      header: "Actions",
      width: pixel(88),
      renderCell: recipientRowMenu,
    },
  ];

  const recipientNarrowColumns: TableColumn<PolicyDistributionRecipient>[] = [
    {
      key: "recipient",
      header: "Recipient",
      width: proportional(1),
      renderCell: (recipient) => (
        <InlineRow justify="between" vAlign="start">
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
          {recipientRowMenu(recipient)}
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
      renderCell: () => <Text color="secondary">Direct (legacy)</Text>,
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
                "Direct (legacy)",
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
    const existing = new Set((matchingRoundDetail?.recipients ?? []).map((recipient) => recipient.personId));
    return addPeople
      .filter((person) => !existing.has(person.id))
      .map((person) => ({
        value: person.id,
        label: person.email ? `${person.displayName} (${person.email})` : person.displayName,
      }));
  }, [addPeople, matchingRoundDetail?.recipients]);

  const hasAnyHistory = Boolean(
    overview && (overview.rounds.length > 0 || overview.legacyAssignmentsCount > 0),
  );

  return (
    <>
      <Region
        title="Acknowledgements"
        headingId="policy-acknowledgements-heading"
        description="Audience snapshots, per-person acknowledgement states, due tracking, and deterministic round exports."
        actions={regionActions}
        menu={<MoreMenu label="More acknowledgement actions" alignment="end" items={menuItems} />}
      >
        {overviewStatus === "loading" && !overview && (
          <RegionSkeleton label="Loading policy acknowledgements" rows={4} />
        )}

        {overviewStatus === "error" && (
          <Banner
            status="error"
            role="alert"
            title="Could not load policy distribution rounds."
            endContent={<Button label="Retry" variant="secondary" onClick={loadOverview} />}
          />
        )}

        {overview && renewalDue && canStartRenewal && (
          <Banner
            status="warning"
            role="status"
            title="Periodic acknowledgement renewal is due."
            description={
              overview.renewalDueOn
                ? `The configured renewal date (${formatDate(overview.renewalDueOn)}) has arrived. Start a renewal round to request fresh acknowledgements without altering earlier records.`
                : "Start a renewal round to request fresh acknowledgements without altering earlier records."
            }
            endContent={
              <Button
                label="Start renewal round"
                variant="secondary"
                onClick={() => {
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
                ? "Use Assign in the header to distribute this policy version to groups or people."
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
                  {
                    label: activeRound.closedAt ? "Selected round (closed)" : "Current round",
                    value: (
                      <TightStack>
                        <Text as="span" hasTabularNumbers>
                          Round {activeRound.roundNumber} · Revision {activeRound.revision} · Due{" "}
                          <DateText value={activeRound.dueOn} />
                        </Text>
                        {activeRound.nextRenewalOn && (
                          <Text type="supporting" color="secondary">
                            Renewal due <DateText value={activeRound.nextRenewalOn} />
                          </Text>
                        )}
                      </TightStack>
                    ),
                  },
                ]}
              />
            )}

            {isLegacyView && (
              <Facts
                placement="page"
                aria-label="Legacy acknowledgement summary"
                items={[
                  {
                    label: "Acknowledged",
                    value: (
                      <Text as="span" hasTabularNumbers>
                        {overview.legacyAcknowledgedCount} of {overview.legacyAssignmentsCount}
                      </Text>
                    ),
                  },
                  {
                    label: "Scope",
                    value: "Pre-distribution direct assignments",
                  },
                ]}
              />
            )}

            <FilterBar
              label="Filter acknowledgements"
              count={
                isLegacyView
                  ? `${legacyAssignments.length} legacy ${legacyAssignments.length === 1 ? "assignment" : "assignments"}`
                  : matchingRoundDetail && roundStatus !== "error"
                    ? `${matchingRoundDetail.recipients.length} ${matchingRoundDetail.recipients.length === 1 ? "recipient" : "recipients"}`
                    : undefined
              }
            >
              {roundSelectorOptions.length > 0 && (
                <Selector
                  label="Distribution round"
                  isLabelHidden
                  options={roundSelectorOptions}
                  value={selectedRoundId ?? undefined}
                  onChange={(value) => setSelectedRoundId(value)}
                />
              )}
              {!isLegacyView && (
                <>
                  <Selector
                    label="Status"
                    isLabelHidden
                    options={STATUS_FILTER_OPTIONS}
                    value={statusFilter}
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
              <Banner
                status="error"
                role="alert"
                title="Could not load recipients for this round."
                endContent={
                  <Button label="Retry" variant="secondary" onClick={() => loadRound(selectedRoundId, null)} />
                }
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
                  />
                )}
                {matchingRoundDetail.nextBefore && (
                  <Actions>
                    <Button
                      label="Load more recipients"
                      variant="secondary"
                      isLoading={pagingMore}
                      onClick={() => loadRound(matchingRoundDetail.round.id, matchingRoundDetail.nextBefore)}
                    />
                  </Actions>
                )}
              </>
            )}

            {isLegacyView && legacyStatus === "loading" && legacyAssignments.length === 0 && (
              <RegionSkeleton label="Loading legacy assignments" rows={3} />
            )}
            {isLegacyView && legacyStatus === "error" && (
              <Banner
                status="error"
                role="alert"
                title="Could not load legacy assignments."
                endContent={<Button label="Retry" variant="secondary" onClick={() => loadLegacy(null)} />}
              />
            )}
            {isLegacyView && legacyStatus === "ready" && (
              <>
                <RegisterTable
                  kind="records"
                  aria-label="Legacy policy acknowledgement assignments"
                  data={legacyAssignments}
                  idKey="id"
                  emptyState={false}
                  columns={legacyWideColumns}
                  narrowColumns={legacyNarrowColumns}
                />
                {legacyNextBefore && (
                  <Actions>
                    <Button
                      label="Load older assignments"
                      variant="secondary"
                      isLoading={pagingMore}
                      onClick={() => loadLegacy(legacyNextBefore)}
                    />
                  </Actions>
                )}
              </>
            )}
          </ContentStack>
        )}
      </Region>

      {!isLegacyView && matchingRoundDetail && roundStatus !== "error" && matchingRoundDetail.snapshotHistory.length > 0 && (
        <Region
          title="Snapshot history"
          headingId="policy-snapshot-history-heading"
          description="Immutable log of round issuance, joiners added, leavers closed, exclusions, reassignments, and reminders."
        >
          <RegisterTable
            kind="log"
            aria-label="Audience snapshot history"
            data={matchingRoundDetail.snapshotHistory}
            idKey="id"
            emptyState={false}
            columns={eventWideColumns}
            narrowColumns={eventNarrowColumns}
          />
        </Region>
      )}

      {reassignTarget && activeRound && (
        <ReassignRecipientDialog
          access={access}
          policyId={policy.id}
          roundId={activeRound.id}
          recipient={reassignTarget}
          isOpen
          onClose={() => setReassignTarget(null)}
          onSaved={(updated) => {
            setRoundDetail(updated);
            loadOverview();
          }}
          onScopeError={onScopeError}
        />
      )}

      {excludeTarget && (
        <ReasonDialog
          title={`Exclude ${excludeTarget.displayName}?`}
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
          actionVariant="primary"
          isOpen
          isSubmitting={excludeBusy}
          isSubmitDisabled={!excludeReason.trim()}
          error={excludeSubmitError || undefined}
          onClose={() => {
            if (!excludeBusy) setExcludeTarget(null);
          }}
          onSubmit={() => void handleExcludeSubmit()}
        />
      )}

      {confirmRenewal && (
        <ConfirmDialog
          isOpen
          title={`Start renewal round for ${policy.title}?`}
          description="Opens a fresh pending acknowledgement round on the in-force revision for the current audience. Previously recorded acknowledgements stay intact."
          actionLabel="Start renewal round"
          actionVariant="primary"
          isBusy={renewalBusy}
          error={renewalError || undefined}
          onClose={() => {
            if (!renewalBusy) {
              setConfirmRenewal(false);
              setRenewalError("");
            }
          }}
          onConfirm={() => void handleStartRenewal()}
        />
      )}

      {addRecipientsOpen && activeRound && (
        <FormDialog
          title={`Add recipients to round ${activeRound.roundNumber}`}
          subtitle={policy.title}
          isOpen
          onClose={() => {
            if (!addBusy) {
              addPeopleAbort.current?.abort();
              setAddRecipientsOpen(false);
            }
          }}
          onSubmit={() => void handleAddRecipientsSubmit()}
          submitLabel="Add recipients"
          isSubmitting={addBusy}
          isSubmitDisabled={addPeopleLoading}
          disabledReason={
            addPersonIds.length === 0
              ? "Select at least one person to add."
              : addDueDateRejected
                ? "Enter a valid UTC due date, or leave it empty."
                : undefined
          }
          error={addError || undefined}
        >
          <MultiSelector
            label="People"
            placeholder={addPeopleLoading ? "Loading people" : "Select people"}
            options={addCandidateOptions}
            value={addPersonIds}
            onChange={setAddPersonIds}
            hasSearch
            searchPlaceholder="Search active people"
            hasClear
            emptyText="All active people are already in this round"
            isLoading={addPeopleLoading}
            isDisabled={addBusy}
          />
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
      )}
    </>
  );
}
