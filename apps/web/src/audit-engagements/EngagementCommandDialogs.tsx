import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { memberInSentence, memberLabel } from "../people/personRecord";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { todayUtcDate } from "../shared/utcDate";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { clearToasts } from "../ui/feedback";
import { formatCount, formatDate, isOpenEnded } from "../ui/format";
import { Facts } from "../ui/layout";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { isValidIsoDate, wasInvited } from "./helpers";
import { auditEngagementKeys } from "./queries";
import { isActive, listRequests } from "./requestsTransport";
import type { AuditEngagement, EngagementReviewer, ReviewSummary } from "./types";

export type EngagementDialog = "release" | "extend" | "reopen" | "complete" | "revoke";

/** The help under the reason of every engagement command that asks for one. */
export function reasonDescription() {
  return translate("recordedInTheActivityLogWithYourName");
}

function revokeNoActiveReviewers() {
  return translate("noReviewersCurrentlyHaveAccessRevokingClosesThisEngagement");
}

function joinNames(names: readonly string[]): string {
  const last = names.at(-1);
  if (last === undefined) return "";
  if (names.length === 1) return last;
  return translate("valueAndLast", { value: names.slice(0, -1).join(", "), last });
}

function activeReviewersSorted(reviewers: readonly EngagementReviewer[]): EngagementReviewer[] {
  const activeByMemberId = new Map<string, EngagementReviewer>();
  for (const reviewer of reviewers) {
    if (reviewer.removedAt != null) continue;
    const existing = activeByMemberId.get(reviewer.memberId);
    if (!existing) {
      activeByMemberId.set(reviewer.memberId, reviewer);
    } else {
      const preferred = reviewer.lead && !existing.lead ? reviewer : existing;
      activeByMemberId.set(reviewer.memberId, {
        ...preferred,
        lead: existing.lead || reviewer.lead,
        signedIn: existing.signedIn || reviewer.signedIn,
      });
    }
  }
  return [...activeByMemberId.values()].sort(
    (left, right) =>
      Number(right.lead) - Number(left.lead)
      || memberLabel(left).localeCompare(memberLabel(right))
      || left.memberId.localeCompare(right.memberId),
  );
}

/** One-sentence consequence copy for revoking an engagement, matching its real state and active reviewers. */
export function revokeConsequence(
  engagement: AuditEngagement,
  reviewers?: readonly EngagementReviewer[],
): string {
  if (engagement.state === "completed") {
    return translate("reviewerAccessAlreadyEndedAtCompletionRevokingPermanentlyPrevents");
  }
  if (engagement.state === "access_ended") {
    return translate("reviewerAccessHasAlreadyEndedRevokingClosesThisEngagement");
  }
  if (engagement.state === "draft") {
    if (reviewers === undefined) {
      return engagement.activeReviewers > 0
        ? translate("thisDraftHasNotBeenReleasedRevokingCancelsPending")
        : translate("thisDraftHasNotBeenReleasedRevokingClosesIt");
    }
    const activeNames = activeReviewersSorted(reviewers).map((reviewer) => memberInSentence(reviewer));
    return activeNames.length > 0
      ? translate("thisDraftHasNotBeenReleasedRevokingCancelsPending2", { activeNames: joinNames(activeNames) })
      : translate("thisDraftHasNotBeenReleasedRevokingClosesIt");
  }
  if (engagement.state === "access_scheduled") {
    if (reviewers === undefined) {
      return engagement.activeReviewers > 0
        ? translate("scheduledReviewerAccessIsCancelledBeforeItBeginsAnd")
        : translate("scheduledAccessIsCancelledBeforeItBeginsAndThis");
    }
    const activeNames = activeReviewersSorted(reviewers).map((reviewer) => memberInSentence(reviewer));
    return activeNames.length > 0
      ? translate("scheduledAccessForActiveNamesIsCancelledBeforeItBegins", { activeNames: joinNames(activeNames) })
      : translate("scheduledAccessIsCancelledBeforeItBeginsAndThis");
  }
  if (engagement.state === "reviewer_removed") {
    return revokeNoActiveReviewers();
  }
  if (reviewers === undefined) {
    if (engagement.activeReviewers <= 0) return revokeNoActiveReviewers();
    return translate("everyReviewerLosesAccessNowRecordedWorkStaysRead");
  }
  const active = activeReviewersSorted(reviewers);
  if (active.length === 0) return revokeNoActiveReviewers();
  const signedIn = active.filter((reviewer) => reviewer.signedIn || !wasInvited(reviewer)).map((reviewer) => memberInSentence(reviewer));
  const invitedOnly = active.filter((reviewer) => !reviewer.signedIn && wasInvited(reviewer)).map((reviewer) => memberInSentence(reviewer));
  if (signedIn.length > 0 && invitedOnly.length > 0) {
    const invitedClause = translate("pendingInvite", { count: invitedOnly.length, invitedOnly: joinNames(invitedOnly) });
    return translate("signedinValueAccessNowAndInvitedClauseCancelledRecordedWork", { signedIn: joinNames(signedIn), value: translate("losesAccess", { count: signedIn.length }), invitedClause });
  }
  if (signedIn.length > 0) {
    return translate("signedinValueAccessNowRecordedWorkStaysReadOnly", { signedIn: joinNames(signedIn), value: translate("losesAccess", { count: signedIn.length }) });
  }
  const invitedClause = translate("cancelInvite", { count: invitedOnly.length, invitedOnly: joinNames(invitedOnly) });
  return translate("invitedclauseCancelledRecordedWorkStaysReadOnly", { invitedClause });
}

function ReasonDialog({ isOpen, engagementId, title, description, submitLabel, busy, error, withEndDate, currentEnd, returnFocusFallbackRef, onSubmit, onClose }: {
  isOpen: boolean;
  engagementId: string;
  title: string;
  description: string;
  submitLabel: string;
  busy: boolean;
  error: string;
  withEndDate: boolean;
  currentEnd?: string | null;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onSubmit: (input: { reason: string; accessEndsOn?: string }) => void;
  onClose: () => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const [reason, setReason] = useState("");
  const [endsOn, setEndsOn] = useState("");
  const [endTouched, setEndTouched] = useState(false);
  const [endDateRejected, setEndDateRejected] = useState(false);
  const [reasonTouched, setReasonTouched] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const openKey = isOpen ? engagementId : null;
  const [lastOpenKey, setLastOpenKey] = useState(openKey);
  const [openEpoch, setOpenEpoch] = useState(0);
  if (openKey !== lastOpenKey) {
    setLastOpenKey(openKey);
    if (openKey !== null) {
      setOpenEpoch(openEpoch + 1);
      setReason("");
      setEndsOn("");
      setEndTouched(false);
      setEndDateRejected(false);
      setReasonTouched(false);
      setSubmitted(false);
    }
  }
  const trimmedReason = reason.trim();
  const reasonError = trimmedReason === ""
    ? auditT("enterTheReason")
    : codePointLength(trimmedReason) > TEXT_MAX
      ? auditT("useUpToLimitCharacters", { limit: formatCount(TEXT_MAX) })
      : "";
  const endError = !withEndDate
    ? ""
    : endDateRejected
      ? auditT("enterAValidDate")
      : !isValidIsoDate(endsOn)
        ? auditT("chooseTheNewLastDayOfAccess")
        : currentEnd && !isOpenEnded(currentEnd) && endsOn <= currentEnd
          ? auditT("chooseADayAfterCurrentEnd", { currentEnd: formatDate(currentEnd) })
          : "";

  function submit() {
    setSubmitted(true);
    if (busy || reasonError || endError) return;
    onSubmit({ reason: trimmedReason, ...(withEndDate ? { accessEndsOn: endsOn } : {}) });
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={title}
      onSubmit={submit}
      submitLabel={submitLabel}
      isSubmitting={busy}
      error={error || undefined}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <Text as="p">{description}</Text>
      {/* Without a new end date the present one stays: the reader sees here whether access has to be extended. */}
      {!withEndDate && currentEnd && (
        <Facts placement="stack">
          <MetadataListItem label={auditT(currentEnd < todayUtcDate() ? "accessEnded" : "accessEnds")}>
            {isOpenEnded(currentEnd) ? auditT("noEndDate") : <DateText value={currentEnd} />}
          </MetadataListItem>
        </Facts>
      )}
      {withEndDate && (
        <DateField
          key={openEpoch}
          label={auditT("newLastDayOfAccess")}
          isDisabled={busy}
          description={!currentEnd ? auditT("utc") : isOpenEnded(currentEnd) ? auditT("utcAccessNowHasNoEndDate") : auditT("utcAccessNowEndsCurrentEnd", { currentEnd: formatDate(currentEnd) })}
          value={isValidIsoDate(endsOn) ? endsOn as ISODateString : undefined}
          onChange={(value) => {
            setEndsOn(value ?? "");
            setEndTouched(true);
          }}
          onBlur={() => setEndTouched(true)}
          onEntryErrorChange={(entry) => setEndDateRejected(entry !== null)}
          status={(submitted || endTouched || endDateRejected) && endError ? { type: "error", message: endError } : undefined}
        />
      )}
      <TextArea
        label={auditT("reason2")}
        value={reason}
        onChange={(value) => {
          setReason(value);
          setReasonTouched(true);
        }}
        onBlur={() => setReasonTouched(true)}
        maxLength={TEXT_MAX}
        isDisabled={busy}
        labelTooltip={reasonDescription()}
        status={(submitted || reasonTouched) && reasonError ? { type: "error", message: reasonError } : undefined}
      />
    </FormDialog>
  );
}

/** What releasing shows the audit team, and when. */
function releaseConsequence({ accessStartsOn, accessEndsOn }: AuditEngagement, reviewers: readonly EngagementReviewer[] | undefined) {
  const when = accessStartsOn && accessEndsOn
    ? isOpenEnded(accessEndsOn)
      ? translate("fromAccessStartsOnWithNoEndDate", { accessStartsOn: formatDate(accessStartsOn) })
      : translate("fromAccessStartsOnToAccessEndsOn", { accessStartsOn: formatDate(accessStartsOn), accessEndsOn: formatDate(accessEndsOn) })
    : "";
  const consequence = translate("everyReviewerOnTheAuditTeamCanOpenThe", { when });
  const hasReviewer = reviewers === undefined || reviewers.some((reviewer) => reviewer.removedAt === null);
  return hasReviewer ? consequence : translate("releaseWithoutReviewer", { consequence });
}

/** Live consequence copy for completing an engagement, naming any unresolved work before locking. */
function completeConsequence(
  engagement: AuditEngagement,
  reviewSummary: ReviewSummary | undefined,
  /** `undefined` when the requests could not be read. */
  openRequests: number | undefined,
  isReviewer: boolean,
): string {
  const flagged = reviewSummary?.flagged ?? engagement.flaggedItems ?? 0;
  const openFollowUps = engagement.openFollowUps ?? 0;
  const unreviewed = reviewSummary?.waitingForReview ?? engagement.itemsToReview;
  const outstanding: string[] = [];
  if (flagged > 0) {
    outstanding.push(translate("counts.flaggedItem", { count: flagged, value: inlineCount(flagged) }));
  }
  if (openFollowUps > 0) {
    outstanding.push(translate("counts.openFollowUp", { count: openFollowUps, value: inlineCount(openFollowUps) }));
  }
  if (openRequests) {
    outstanding.push(translate("counts.openRequest", { count: openRequests, value: inlineCount(openRequests) }));
  }
  if (unreviewed > 0) {
    outstanding.push(translate("counts.unreviewedItem", { count: unreviewed, value: inlineCount(unreviewed) }));
  }
  const warning = (outstanding.length > 0
    ? translate("thisEngagementStillHasOutstanding", { outstanding: joinNames(outstanding) })
    : "") + (openRequests === undefined ? translate("openRequestsUnknown") : "");
  if (isReviewer) {
    return translate("warningCompletingEndsYourAccessImmediatelyAndMakesSelections", { warning });
  }
  return translate("warningSelectionsAndDispositionsBecomeReadOnlyForEveryone", { warning });
}

/**
 * The dialogs behind the engagement's header and More menu. Releasing, destructive and locking actions confirm with
 * their consequence.
 */
export function EngagementCommandDialogs({ access, open, engagement, reviewers, reviewSummary, isReviewer = false, menuTriggerRef, busy, error, onClose, onRelease, onExtend, onReopen, onComplete, onRevoke }: {
  access: WorkspaceAccess;
  open?: EngagementDialog;
  engagement: AuditEngagement;
  reviewers?: readonly EngagementReviewer[];
  reviewSummary?: ReviewSummary;
  isReviewer?: boolean;
  menuTriggerRef?: RefObject<HTMLElement | null>;
  busy: boolean;
  error: string;
  onClose: () => void;
  onRelease: () => void;
  onExtend: (input: { reason: string; accessEndsOn?: string }) => void;
  onReopen: (input: { reason: string }) => void;
  onComplete: () => void;
  onRevoke: () => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const requests = useQuery({
    queryKey: auditEngagementKeys.requests(access, engagement.id),
    queryFn: ({ signal }) => listRequests(engagement.id, withRequestTimeout(signal)),
    enabled: open === "complete",
  });
  const openRequests = requests.data?.requests.filter(isActive).length ?? 0;
  useEffect(() => {
    if (open) clearToasts();
  }, [open]);

  return (
    <>
      <ConfirmDialog
        isOpen={open === "release"}
        onClose={onClose}
        title={auditT("releaseTitleToTheAuditTeam", { title: engagement.title })}
        description={releaseConsequence(engagement, reviewers)}
        actionLabel={auditT("release")}
        actionVariant="primary"
        isBusy={busy}
        onConfirm={onRelease}
      />
      <ReasonDialog isOpen={open === "extend"} engagementId={engagement.id} title={auditT("extendAccess")} submitLabel={auditT("extendAccess")} withEndDate
        currentEnd={engagement.accessEndsOn}
        description={auditT("theAuditTeamKeepsAccessToTitleUntilThe", { title: engagement.title })}
        busy={busy} error={open === "extend" ? error : ""} returnFocusFallbackRef={menuTriggerRef}
        onSubmit={onExtend} onClose={onClose} />
      <ReasonDialog isOpen={open === "reopen"} engagementId={engagement.id} title={auditT("reopenTitle", { title: engagement.title })} submitLabel={auditT("reopen")} withEndDate={false}
        currentEnd={engagement.accessEndsOn}
        description={auditT("selectionsAndDispositionsCanChangeAgainExtendAccessIf")}
        busy={busy} error={open === "reopen" ? error : ""} returnFocusFallbackRef={menuTriggerRef}
        onSubmit={onReopen} onClose={onClose} />
      <ConfirmDialog
        isOpen={open === "complete"}
        onClose={onClose}
        title={auditT("completeTitle", { title: engagement.title })}
        description={completeConsequence(engagement, reviewSummary, requests.isError ? undefined : openRequests, isReviewer)}
        isChecking={requests.isFetching}
        error={open === "complete" && error ? error : undefined}
        actionLabel={auditT("completeEngagement")}
        actionVariant="primary"
        isBusy={busy}
        returnFocusFallbackRef={menuTriggerRef}
        onConfirm={onComplete}
      />
      <ConfirmDialog
        isOpen={open === "revoke"}
        onClose={onClose}
        title={auditT("revokeTitle", { title: engagement.title })}
        description={revokeConsequence(engagement, reviewers)}
        error={open === "revoke" && error ? error : undefined}
        actionLabel={open === "revoke" && error ? auditT("retry") : auditT("revokeEngagement")}
        actionVariant="destructive"
        isBusy={busy}
        returnFocusFallbackRef={menuTriggerRef}
        onConfirm={onRevoke}
      />
    </>
  );
}
