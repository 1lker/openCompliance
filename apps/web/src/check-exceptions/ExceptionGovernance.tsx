import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { evidenceHref } from "../overview-workflow/workflowState";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import type { PersonRecord } from "../ui/Person";
import { Actions, ContentStack, Facts, InlineFacts, InlineRow, ListRow, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { decidedAsLabel, NO_INDEPENDENT_APPROVER, singleOperatorText } from "./approvalMark";
import { CoveredBy, CoveredRuns } from "./ExceptionCoverage";
import ExceptionDecisionForm from "./ExceptionDecisionForm";
import ExceptionForm from "./ExceptionForm";
import { renewalTarget } from "./route";
import { exceptionReasons, type CheckException, type ExceptionResponse, type VerifiedRetest } from "./transport";
import { useCheckException } from "./useCheckException";
import { useEarlierExceptions } from "./useEarlierExceptions";
import VerifiedRetestPicker from "./VerifiedRetestPicker";

const decisionLabels: Record<"approved" | "rejected", string> = { approved: "Approved", rejected: "Rejected" };
const undecidableNote = "The evidence it was proposed on changed. A new proposal is the way forward.";
const undecidableProposeNote = "The evidence it was proposed on changed. Use Propose exception to make a new proposal.";

/** The person who did something and when, on two lines. */
function ActedBy({ person, at, secondary }: { person: PersonRecord | null | undefined; at: string; secondary?: string }) {
  return (
    <TightStack>
      <MemberPerson person={person} secondary={secondary} inline />
      <Text type="supporting" color="secondary"><DateText value={at} withTime /></Text>
    </TightStack>
  );
}

/**
 * An exception's leading facts, in reading order: its state, its owner, its expiry, and who decided or withdrew it.
 * A focused exception page leads its strip with them (`splitFacts`).
 */
export function exceptionLeadFacts(proposal: CheckException) {
  const { decision, withdrawal } = proposal;
  const expiry = expiryLabel(proposal.state);
  return (
    <>
      <MetadataListItem label="Exception">
        <ExceptionStateText state={proposal.state} proposedAt={proposal.proposedAt} expiresAt={proposal.expiresAt} />
      </MetadataListItem>
      <MetadataListItem label="Owner"><MemberPerson person={proposal.owner} /></MetadataListItem>
      {expiry && <MetadataListItem label={expiry}><DateText value={proposal.expiresAt} withTime /></MetadataListItem>}
      {decision && (
        <MetadataListItem label="Decided by">
          <ActedBy person={decision.decidedBy} at={decision.decidedAt} secondary={decidedAsLabel(decision.decidedAs)} />
        </MetadataListItem>
      )}
      {withdrawal && (
        <MetadataListItem label="Withdrawn by">
          <ActedBy person={withdrawal.withdrawnBy} at={withdrawal.withdrawnAt} />
        </MetadataListItem>
      )}
    </>
  );
}

/** An exception's other facts: who proposed it, a decision its state no longer shows, and what it rests on. */
export function exceptionOtherFacts(proposal: CheckException) {
  const { decision } = proposal;
  return (
    <>
      <MetadataListItem label="Proposed by">
        <ActedBy person={proposal.proposedBy} at={proposal.proposedAt} />
      </MetadataListItem>
      {decision && proposal.state !== decision.decision && (
        <MetadataListItem label="Recorded decision">{decisionLabels[decision.decision]}</MetadataListItem>
      )}
      {proposal.riskTitle && (
        <MetadataListItem label="Accepted risk"><Text>{proposal.riskTitle}</Text></MetadataListItem>
      )}
      {proposal.compensatingControl && (
        <MetadataListItem label="Compensating control">
          <TightStack>
            <Text>{proposal.compensatingControl.controlTitle}</Text>
            <Text type="supporting" color="secondary">Control revision {proposal.compensatingControl.controlRevision}</Text>
          </TightStack>
        </MetadataListItem>
      )}
    </>
  );
}

/**
 * The proposal and its decision. In a peek its facts stand beside the rationale they belong to; on a page (`withFacts`
 * false) the page's strip and Details hold them, and only the rationale is drawn here.
 */
function ExceptionRecord({ proposal, withFacts }: { proposal: CheckException; withFacts: boolean }) {
  const { decision, withdrawal } = proposal;
  const expiry = expiryLabel(proposal.state);
  return (
    <ContentStack>
      {withFacts && (
        <Facts placement="peek">
          <MetadataListItem label="Owner"><MemberPerson person={proposal.owner} /></MetadataListItem>
          <MetadataListItem label="Proposed by">
            <ActedBy person={proposal.proposedBy} at={proposal.proposedAt} />
          </MetadataListItem>
          {expiry && <MetadataListItem label={expiry}><DateText value={proposal.expiresAt} withTime /></MetadataListItem>}
          {withdrawal && (
            <MetadataListItem label="Withdrawn by">
              <ActedBy person={withdrawal.withdrawnBy} at={withdrawal.withdrawnAt} />
            </MetadataListItem>
          )}
          {proposal.riskTitle && (
            <MetadataListItem label="Accepted risk"><Text>{proposal.riskTitle}</Text></MetadataListItem>
          )}
          {proposal.compensatingControl && (
            <MetadataListItem label="Compensating control">
              <TightStack>
                <Text>{proposal.compensatingControl.controlTitle}</Text>
                <Text type="supporting" color="secondary">Control revision {proposal.compensatingControl.controlRevision}</Text>
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>
      )}
      {proposal.reasonCode && (
        <TightStack>
          <Text type="label">Reason</Text>
          <Text as="p">{exceptionReasons[proposal.reasonCode].label}</Text>
        </TightStack>
      )}
      <TightStack>
        <Text type="label">Proposal rationale</Text>
        <WrittenText as="p">{proposal.reason}</WrittenText>
      </TightStack>
      {decision && (
        <>
          {withFacts && (
            <Facts placement="peek">
              {proposal.state !== decision.decision && (
                <MetadataListItem label="Recorded decision">{decisionLabels[decision.decision]}</MetadataListItem>
              )}
              <MetadataListItem label="Decided by">
                <ActedBy person={decision.decidedBy} at={decision.decidedAt} secondary={decidedAsLabel(decision.decidedAs)} />
              </MetadataListItem>
            </Facts>
          )}
          {decision.singleOperator && <Text as="p" color="secondary">{singleOperatorText(proposal)}</Text>}
          <TightStack>
            <Text type="label">Decision rationale</Text>
            <WrittenText as="p">{decision.reason}</WrittenText>
          </TightStack>
        </>
      )}
    </ContentStack>
  );
}

/**
 * The earlier exceptions of the check, newest first: what this one renews. `earlier` is the newest
 * page and `nextBefore` pages through the older ones. A rejected exception, and one that can no
 * longer be decided, has no expiry; the latter says so. A pending one shows the date it asks for.
 * `proposeTarget` (given when the viewer may propose) is the one a new proposal replaces, whose
 * note points to the check's own propose action.
 */
function RenewalChain({ checkId, earlier, nextBefore, proposeTarget, onAccessError }: {
  checkId: string;
  earlier: CheckException[];
  nextBefore: string | null;
  proposeTarget?: string;
  onAccessError: (failure: ApiError) => void;
}) {
  const headingId = useId();
  const more = useEarlierExceptions(checkId, nextBefore, onAccessError);
  const items = [...earlier, ...more.older];
  if (items.length === 0) return null;
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Text type="label" id={headingId}>Earlier exceptions</Text>
      <Rows aria-labelledby={headingId}>
        {items.map((item) => {
          const expiry = item.state === "expired" ? null : expiryLabel(item.state);
          const metaTitle = [
            `Proposed ${formatDate(item.proposedAt)}`,
            expiry ? `${expiry} ${formatDate(item.expiresAt)}` : null,
            item.withdrawal ? `Withdrawn ${formatDate(item.withdrawal.withdrawnAt)}` : null,
            item.riskTitle ? `Risk ${item.riskTitle}` : null,
          ].filter(Boolean).join(", ");
          const hasBody = Boolean(item.reasonCode || item.decision?.singleOperator || item.state === "undecidable");
          return (
            <ListRow
              key={item.id}
              title={<ExceptionStateText state={item.state} proposedAt={item.proposedAt} expiresAt={item.expiresAt} />}
              meta={(
                <InlineFacts
                  items={[
                    <Fragment key="proposed">Proposed <DateText value={item.proposedAt} /></Fragment>,
                    expiry ? <Fragment key="expiry">{expiry} <DateText value={item.expiresAt} /></Fragment> : null,
                    item.withdrawal ? (
                      <Fragment key="withdrawn">Withdrawn <DateText value={item.withdrawal.withdrawnAt} /></Fragment>
                    ) : null,
                    item.riskTitle ? `Risk ${item.riskTitle}` : null,
                  ]}
                />
              )}
              metaTitle={metaTitle}
              body={hasBody ? (
                <TightStack>
                  {item.reasonCode && <Text type="supporting" color="secondary">{exceptionReasons[item.reasonCode].label}</Text>}
                  {item.decision?.singleOperator && <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>}
                  {item.state === "undecidable" && (
                    <Text color="secondary">
                      {item.id === proposeTarget ? undecidableProposeNote : undecidableNote}
                    </Text>
                  )}
                </TightStack>
              ) : undefined}
            />
          );
        })}
      </Rows>
      {more.failed && (
        <PageFailure
          kind="load"
          title="Could not load earlier exceptions."
          onRetry={more.load}
        />
      )}
      {more.hasMore && !more.failed && (
        <Actions stretchBelow="narrow"><Button label="Show earlier exceptions" variant="secondary" isLoading={more.loading} onClick={more.load} /></Actions>
      )}
    </ContentStack>
  );
}

/** The subject's newest exception, proposed on another run and waiting for a decision. */
function PendingElsewhere({ pending, canProposeLater }: { pending: CheckException; canProposeLater: boolean }) {
  const headingId = useId();
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Text type="label" id={headingId}>Exception waiting for a decision</Text>
      <Text as="p">
        An exception for this rule and target, proposed on another run, is waiting for an approver&apos;s decision.
        {canProposeLater && " You can propose or renew one after it is decided."}
      </Text>
      <InlineRow>
        <ExceptionStateText state={pending.state} proposedAt={pending.proposedAt} expiresAt={pending.expiresAt} />
        <DueText date={pending.expiresAt} state="none" prefix={expiryLabel(pending.state) ?? undefined} />
      </InlineRow>
      {pending.reasonCode && (
        <TightStack>
          <Text type="label">Reason</Text>
          <Text as="p">{exceptionReasons[pending.reasonCode].label}</Text>
        </TightStack>
      )}
      {pending.checkId && <Link href={evidenceHref(pending.checkId)} color="inherit">Open the exception</Link>}
    </ContentStack>
  );
}

/** The verified retest linked to an exception. On a page its facts are one list in the region, never a second strip. */
function RetestSummary({ retest, placement }: { retest: VerifiedRetest; placement: "peek" | "page" }) {
  const headingId = useId();
  const people = (
    <>
      <MetadataListItem label="Observed"><DateText value={retest.observedAt} withTime /></MetadataListItem>
      <MetadataListItem label="Verified by">
        <TightStack>
          {retest.verifiedByMemberId
            ? <MemberPerson person={retest.verifiedBy} inline />
            : <Text>Passing run</Text>}
          <Text type="supporting" color="secondary"><DateText value={retest.verifiedAt} withTime /></Text>
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label="Linked by">
        <ActedBy person={retest.linkedBy} at={retest.linkedAt} />
      </MetadataListItem>
    </>
  );
  const identifiers = (
    <>
      <MetadataListItem label="Remediation"><Identifier value={retest.remediationId} label="remediation" /></MetadataListItem>
      <MetadataListItem label="Proof check"><Identifier value={retest.proofCheckId} label="proof check" /></MetadataListItem>
      {retest.proofRunId && (
        <MetadataListItem label="Scheduled run"><Identifier value={retest.proofRunId} label="scheduled run" /></MetadataListItem>
      )}
      <MetadataListItem label="Proof revision fingerprint">
        <Identifier value={retest.proofEvidenceRevisionDigest} label="proof revision fingerprint" />
      </MetadataListItem>
    </>
  );
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Text type="label" id={headingId}>Verified retest</Text>
      {placement === "page" ? (
        <Facts placement="pane">{people}{identifiers}</Facts>
      ) : (
        <>
          <Facts placement="peek">{people}</Facts>
          <Facts placement="peek">{identifiers}</Facts>
        </>
      )}
    </ContentStack>
  );
}

export default function ExceptionGovernance({
  access, checkId, checkTitle, digest, historical = false, factsPlacement = "peek", level = 3,
  expectedExceptionId, initial, revalidateSession, onCheckUnavailable, reloadEvidence, onProposalChange,
}: {
  access: WorkspaceAccess;
  checkId: string;
  checkTitle?: string;
  digest: string;
  historical?: boolean;
  /**
   * `"peek"`: the exception's state and facts stand in this region. `"page"`: the page draws them in its strip and
   * Details from `exceptionLeadFacts` and `exceptionOtherFacts`, kept current through `onProposalChange`.
   */
  factsPlacement?: "peek" | "page";
  /** Called with the exception this region shows whenever it changes. */
  onProposalChange?: (proposal: CheckException | undefined) => void;
  level?: 2 | 3;
  expectedExceptionId?: string;
  initial?: ExceptionResponse;
  revalidateSession: (error?: ApiError, signal?: AbortSignal) => Promise<boolean>;
  onCheckUnavailable: () => void;
  reloadEvidence: () => void;
}) {
  const { workspaceId, memberId, role, presets, capabilities } = access;
  const followsUp = reachesSection(access, "proposeException") && reachesSection(access, "linkRetest");
  const scope = useMemo(() => ({
    access: { workspaceId, memberId, role, presets, capabilities }, checkId, digest, expectedExceptionId, followsUp,
  }), [workspaceId, memberId, role, presets, capabilities, checkId, digest, expectedExceptionId, followsUp]);
  const vm = useCheckException(scope, revalidateSession, onCheckUnavailable, historical, initial);
  const proposal = vm.data?.exception ?? undefined;
  const withFacts = factsPlacement === "peek";
  useEffect(() => {
    onProposalChange?.(proposal);
  }, [onProposalChange, proposal]);
  const [mode, setMode] = useState<"proposal" | "decision" | "retest">("proposal");
  const canEdit = vm.canPropose || vm.canWithdraw || vm.canDecide || vm.canLinkRetest;
  const showingForm = vm.formOpen && (mode === "retest" ? vm.canLinkRetest : mode === "decision" ? vm.canDecide : vm.canPropose);
  const renewing = vm.canPropose && vm.renewsExceptionId !== undefined;
  const deepLinked = useRef(false);
  const headingId = useId();
  const opened = useRef(false);
  const opener = useRef<HTMLButtonElement>(null);
  const menuOpener = useRef<HTMLButtonElement>(null);
  const lastOpener = useRef<"button" | "menu">("button");
  const conflictAction = useRef<HTMLButtonElement>(null);
  function open(next: typeof mode, source: "button" | "menu" = "button") {
    lastOpener.current = source;
    setMode(next);
    vm.openForm();
  }
  type HeadingAction = {
    id: "decision" | "proposal" | "retest" | "withdraw";
    label: string;
    destructive?: boolean;
    onClick: (source: "button" | "menu") => void;
  };
  const headingActions: HeadingAction[] = [
    ...(vm.canDecide ? [{
      id: "decision" as const,
      label: "Record exception decision",
      onClick: (source: "button" | "menu") => open("decision", source),
    }] : []),
    ...(vm.canPropose ? [{
      id: "proposal" as const,
      label: renewing ? "Renew exception" : "Propose exception",
      onClick: (source: "button" | "menu") => open("proposal", source),
    }] : []),
    ...(vm.canLinkRetest ? [{
      id: "retest" as const,
      label: "Choose verified retest",
      onClick: (source: "button" | "menu") => open("retest", source),
    }] : []),
    ...(vm.canWithdraw ? [{
      id: "withdraw" as const,
      label: "Withdraw proposal",
      destructive: true,
      onClick: (source: "button" | "menu") => {
        lastOpener.current = source;
        vm.openWithdraw();
      },
    }] : []),
  ];
  // Keep at most one visible action and never render a 1-item menu or a visible destructive action beside others.
  const visibleAction = headingActions.length === 1 || headingActions.length >= 3 ? headingActions[0] : undefined;
  const overflowActions = headingActions.length === 2
    ? headingActions
    : headingActions.length >= 3
      ? headingActions.slice(1)
      : [];
  const menuItems = overflowActions.flatMap((action, index) => [
    ...(action.destructive && index > 0 ? [{ type: "divider" as const }] : []),
    {
      id: action.id,
      label: action.label,
      ...(action.destructive ? { variant: "destructive" as const } : {}),
      onClick: () => action.onClick("menu"),
    },
  ]);

  // A link from Needs attention (`renew=<exception>`) opens the renewal of that exception once it is renewable.
  useEffect(() => {
    if (deepLinked.current || historical || !renewing || vm.formOpen) return;
    if (renewalTarget(window.location.search) !== vm.renewsExceptionId) return;
    deepLinked.current = true;
    open("proposal");
  });

  useLayoutEffect(() => {
    const wasOpen = opened.current;
    opened.current = Boolean(showingForm);
    if (wasOpen && !showingForm) {
      const trigger = lastOpener.current === "menu" ? menuOpener : opener;
      return focusAfterClosingModals(
        () => conflictAction.current ?? trigger.current ?? opener.current ?? document.getElementById(headingId),
      );
    }
  }, [headingId, showingForm]);

  const regionActions = canEdit && visibleAction ? (
    <Button
      ref={opener}
      label={visibleAction.label}
      variant="secondary"
      isDisabled={vm.saving || vm.withdrawing}
      onClick={() => visibleAction.onClick("button")}
    />
  ) : undefined;

  return (
    <Region
      title={historical ? "Historical exception governance" : "Exception governance"}
      level={level}
      headingId={headingId}
      isFocusTarget
      aria-busy={vm.status === "loading"}
      actions={regionActions}
      menu={canEdit && menuItems.length > 0 ? (
        <MoreMenu
          ref={menuOpener}
          label="More exception actions"
          alignment="end"
          isDisabled={vm.saving || vm.withdrawing}
          items={menuItems}
        />
      ) : undefined}
    >
      {proposal && withFacts && (
        <ExceptionStateText state={proposal.state} proposedAt={proposal.proposedAt} expiresAt={proposal.expiresAt} />
      )}
      {vm.status === "loading" && <RegionSkeleton label="Loading exception governance" rows={2} />}
      {vm.status === "error" && (
        <PageFailure
          kind="load"
          title="Could not load exception governance"
          onRetry={() => void vm.reload()}
        />
      )}
      {vm.status === "unavailable" && (
        <PageFailure
          kind="refresh"
          announcement="alert"
          title="Exception access unavailable"
          action={(
            <Button label="Retry" variant="secondary"
              isDisabled={vm.rechecking} onClick={() => void vm.reload()} />
          )}
        />
      )}
      {vm.conflict && (
        <Banner status="warning" role="alert"
          title={vm.conflict === "revision" ? "The evidence revision changed." : "The exception proposal changed."}
          endContent={<Button ref={conflictAction} variant="secondary"
            label={vm.conflict === "revision" ? "Reload latest revision" : "Reload exception"}
            isDisabled={vm.status === "loading"} onClick={vm.conflict === "revision" ? reloadEvidence : () => void vm.reload()} />} />
      )}
      {proposal?.state === "undecidable" && <Text as="p" color="secondary">{undecidableNote}</Text>}
      {proposal && <ExceptionRecord proposal={proposal} withFacts={withFacts} />}
      {proposal?.verifiedRetest && <RetestSummary retest={proposal.verifiedRetest} placement={factsPlacement} />}
      {vm.data?.coveredBy && !proposal && <CoveredBy covering={vm.data.coveredBy} />}
      {vm.pendingElsewhere && <PendingElsewhere pending={vm.pendingElsewhere} canProposeLater={followsUp} />}
      {vm.status === "ready" && !proposal && !vm.data?.coveredBy && !vm.pendingElsewhere && (
        <Text as="p" color="secondary">{historical || vm.data?.eligible
          ? "No exception proposal recorded."
          : "Exception proposals are unavailable for this evidence revision."}</Text>
      )}
      {proposal?.decision?.decision === "approved" && <CoveredRuns checkId={checkId} exceptionId={proposal.id} />}
      {vm.data && (
        <RenewalChain key={`${checkId}:${vm.data.earlierNextBefore}`} checkId={checkId} nextBefore={vm.data.earlierNextBefore}
          earlier={vm.data.earlier.filter((item) =>
            item.id !== vm.data?.coveredBy?.exceptionId && item.id !== vm.pendingElsewhere?.id)}
          proposeTarget={vm.canPropose ? vm.replacedByProposal : undefined} onAccessError={vm.ownerAccessError} />
      )}
      <ConfirmDialog
        isOpen={vm.withdrawOpen}
        onClose={vm.closeWithdraw}
        title="Withdraw exception proposal?"
        description="Removes this pending proposal from approvers' queues. You can propose a new exception afterwards."
        error={vm.withdrawError || undefined}
        actionLabel={vm.withdrawError ? "Retry" : "Withdraw proposal"}
        actionVariant="primary"
        cancelLabel="Cancel"
        isBusy={vm.withdrawing}
        onConfirm={() => void vm.withdraw()}
      />
      <OverlayPresence value={showingForm && mode === "retest" && proposal ? proposal : null}>
        {(activeProposal) => (
          <VerifiedRetestPicker access={access} checkId={checkId} busy={vm.saving} error={vm.error}
            onAccessError={vm.ownerAccessError} onCancel={vm.closeForm}
            onLink={(remediation) => void vm.save({ kind: "retest", exception: activeProposal, remediation })} />
        )}
      </OverlayPresence>
      <OverlayPresence value={showingForm && mode === "decision" && proposal ? proposal : null}>
        {(activeProposal) => (
          <ExceptionDecisionForm proposal={activeProposal} checkTitle={checkTitle} notIndependent={vm.notIndependent}
            busy={vm.saving} error={vm.error} approverError={vm.approverError}
            save={(draft) => void vm.save(draft)} cancel={vm.closeForm} />
        )}
      </OverlayPresence>
      <OverlayPresence value={showingForm && mode === "proposal"}>
        <ExceptionForm access={access} checkTitle={checkTitle} renewsExceptionId={vm.renewsExceptionId}
          latestExpiresAt={vm.data?.latestExpiresAt} maximumMonths={vm.data?.maximumMonths} busy={vm.saving} error={vm.error}
          onOwnerAccessError={vm.ownerAccessError} save={(draft) => void vm.save(draft)} cancel={vm.closeForm} />
      </OverlayPresence>
    </Region>
  );
}
