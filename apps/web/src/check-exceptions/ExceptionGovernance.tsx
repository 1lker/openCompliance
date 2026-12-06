import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { evidenceHref } from "../overview-workflow/workflowState";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { Identifier } from "../ui/Identifier";
import { DueText } from "../ui/status/DueText";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import { WrittenText } from "../ui/WrittenText";
import { decidedAsLabel, NO_INDEPENDENT_APPROVER, singleOperatorText } from "./approvalMark";
import { CoveredBy, CoveredRuns } from "./ExceptionCoverage";
import ExceptionDecisionForm from "./ExceptionDecisionForm";
import ExceptionForm from "./ExceptionForm";
import { renewalTarget } from "./route";
import { exceptionReasons, type CheckException, type ExceptionResponse, type VerifiedRetest } from "./transport";
import { useCheckException } from "./useCheckException";
import { useEarlierExceptions } from "./useEarlierExceptions";
import VerifiedRetestPicker from "./VerifiedRetestPicker";
import { reachesSection } from "../workspace-session/capabilities";
import "./check-exceptions.css";

const decisionLabels: Record<"approved" | "rejected", string> = { approved: "Approved", rejected: "Rejected" };
const undecidableNote = "The evidence it was proposed on changed. A new proposal is the way forward.";
const undecidableProposeNote = "The evidence it was proposed on changed. Use Propose exception to make a new proposal.";

function ExceptionRecord({ proposal, narrow }: { proposal: CheckException; narrow: boolean }) {
  const { decision } = proposal;
  const expiry = expiryLabel(proposal.state);
  const orientation = narrow ? "vertical" : "horizontal";
  return (
    <VStack gap={3}>
      <MetadataList label={{ position: "top" }} orientation={orientation}>
        <MetadataListItem label="Owner"><MemberPerson person={proposal.owner} /></MetadataListItem>
        <MetadataListItem label="Proposed by">
          <VStack gap={0.5}>
            <MemberPerson person={proposal.proposedBy} inline />
            <Text type="supporting" color="secondary"><DateText value={proposal.proposedAt} withTime /></Text>
          </VStack>
        </MetadataListItem>
        {expiry && <MetadataListItem label={expiry}><DateText value={proposal.expiresAt} withTime /></MetadataListItem>}
        {proposal.riskTitle && (
          <MetadataListItem label="Accepted risk"><Text>{proposal.riskTitle}</Text></MetadataListItem>
        )}
        {proposal.compensatingControl && (
          <MetadataListItem label="Compensating control">
            <VStack gap={0.5}>
              <Text>{proposal.compensatingControl.controlTitle}</Text>
              <Text type="supporting" color="secondary">Control revision {proposal.compensatingControl.controlRevision}</Text>
            </VStack>
          </MetadataListItem>
        )}
      </MetadataList>
      {proposal.reasonCode && (
        <VStack gap={0.5}>
          <Text type="label">Reason</Text>
          <Text as="p">{exceptionReasons[proposal.reasonCode].label}</Text>
        </VStack>
      )}
      <VStack gap={0.5}>
        <Text type="label">Proposal rationale</Text>
        <WrittenText as="p">{proposal.reason}</WrittenText>
      </VStack>
      {decision && (
        <>
          <Divider />
          <MetadataList label={{ position: "top" }} orientation={orientation}>
            <MetadataListItem label="Recorded decision">{decisionLabels[decision.decision]}</MetadataListItem>
            <MetadataListItem label="Decided by">
              <VStack gap={0.5}>
                <MemberPerson person={decision.decidedBy} secondary={decidedAsLabel(decision.decidedAs)} inline />
                <Text type="supporting" color="secondary"><DateText value={decision.decidedAt} withTime /></Text>
              </VStack>
            </MetadataListItem>
          </MetadataList>
          {decision.singleOperator && <Text as="p" type="supporting">{singleOperatorText(proposal)}</Text>}
          <VStack gap={0.5}>
            <Text type="label">Decision rationale</Text>
            <WrittenText as="p">{decision.reason}</WrittenText>
          </VStack>
        </>
      )}
    </VStack>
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
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <Heading level={3} accessibilityLevel={4} id={headingId}>Earlier exceptions</Heading>
      <List aria-labelledby={headingId} hasDividers edge="flush" className="exception-renewal-chain">
        {items.map((item) => {
          const expiry = item.state === "expired" ? null : expiryLabel(item.state);
          return (
            <ListItem key={item.id} label={<ExceptionStateText state={item.state} proposedAt={item.proposedAt} expiresAt={item.expiresAt} />}
              description={(
                <VStack gap={1}>
                  <Text type="supporting" color="secondary" className="oc-facts-line">
                    <Fact>Proposed <DateText value={item.proposedAt} /></Fact>
                    {expiry && <Fact>{expiry} <DateText value={item.expiresAt} /></Fact>}
                    {item.riskTitle && <Fact>Risk {item.riskTitle}</Fact>}
                  </Text>
                  {item.reasonCode && <Text type="supporting" color="secondary">{exceptionReasons[item.reasonCode].label}</Text>}
                  {item.decision?.singleOperator && <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>}
                  {item.state === "undecidable" && (
                    <Text type="supporting" color="secondary">
                      {item.id === proposeTarget ? undecidableProposeNote : undecidableNote}
                    </Text>
                  )}
                </VStack>
              )} />
          );
        })}
      </List>
      {more.failed && (
        <Banner status="error" role="alert" title="Could not load earlier exceptions."
          endContent={<Button label="Retry" variant="secondary" onClick={more.load} />} />
      )}
      {more.hasMore && !more.failed && (
        <HStack><Button label="Show earlier exceptions" variant="secondary" isLoading={more.loading} onClick={more.load} /></HStack>
      )}
    </VStack>
  );
}

/** The subject's newest exception, proposed on another run and waiting for a decision. */
function PendingElsewhere({ pending, canProposeLater }: { pending: CheckException; canProposeLater: boolean }) {
  const headingId = useId();
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <Heading level={3} accessibilityLevel={4} id={headingId}>Exception waiting for a decision</Heading>
      <Text as="p">
        An exception for this rule and target, proposed on another run, is waiting for an approver&apos;s decision.
        {canProposeLater && " You can propose or renew one after it is decided."}
      </Text>
      <HStack gap={3} wrap="wrap" vAlign="center">
        <ExceptionStateText state={pending.state} proposedAt={pending.proposedAt} expiresAt={pending.expiresAt} />
        <DueText date={pending.expiresAt} state="none" prefix={expiryLabel(pending.state) ?? undefined} />
      </HStack>
      {pending.reasonCode && (
        <VStack gap={0.5}>
          <Text type="label">Reason</Text>
          <Text as="p">{exceptionReasons[pending.reasonCode].label}</Text>
        </VStack>
      )}
      {pending.checkId && <Link href={evidenceHref(pending.checkId)} hasUnderline>Open the exception</Link>}
    </VStack>
  );
}

function RetestSummary({ retest, narrow }: { retest: VerifiedRetest; narrow: boolean }) {
  const headingId = useId();
  const orientation = narrow ? "vertical" : "horizontal";
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <Heading level={3} accessibilityLevel={4} id={headingId}>Verified retest</Heading>
      <MetadataList label={{ position: "top" }} orientation={orientation}>
        <MetadataListItem label="Remediation"><Identifier value={retest.remediationId} label="remediation" /></MetadataListItem>
        <MetadataListItem label="Proof check"><Identifier value={retest.proofCheckId} label="proof check" /></MetadataListItem>
        <MetadataListItem label="Scheduled run"><Identifier value={retest.proofRunId} label="scheduled run" /></MetadataListItem>
        <MetadataListItem label="Proof revision fingerprint">
          <Identifier value={retest.proofEvidenceRevisionDigest} label="proof revision fingerprint" />
        </MetadataListItem>
      </MetadataList>
      <MetadataList label={{ position: "top" }} orientation={orientation}>
        <MetadataListItem label="Observed"><DateText value={retest.observedAt} withTime /></MetadataListItem>
        <MetadataListItem label="Verified by">
          <VStack gap={0.5}>
            <MemberPerson person={retest.verifiedBy} inline />
            <Text type="supporting" color="secondary"><DateText value={retest.verifiedAt} withTime /></Text>
          </VStack>
        </MetadataListItem>
        <MetadataListItem label="Linked by">
          <VStack gap={0.5}>
            <MemberPerson person={retest.linkedBy} inline />
            <Text type="supporting" color="secondary"><DateText value={retest.linkedAt} withTime /></Text>
          </VStack>
        </MetadataListItem>
      </MetadataList>
    </VStack>
  );
}

export default function ExceptionGovernance({
  access, checkId, digest, historical = false, expectedExceptionId, initial, revalidateSession, onCheckUnavailable, reloadEvidence,
}: {
  access: WorkspaceAccess;
  checkId: string;
  digest: string;
  historical?: boolean;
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
  const proposal = vm.data?.exception;
  const [mode, setMode] = useState<"proposal" | "decision" | "retest">("proposal");
  const canEdit = vm.canPropose || vm.canDecide || vm.canLinkRetest;
  const showingForm = vm.formOpen && (mode === "retest" ? vm.canLinkRetest : mode === "decision" ? vm.canDecide : vm.canPropose);
  const renewing = vm.canPropose && vm.renewsExceptionId !== undefined;
  const deepLinked = useRef(false);
  const headingId = useId();
  const narrow = useIsNarrow();
  const opened = useRef(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const menuOpener = useRef<HTMLButtonElement>(null);
  const lastOpener = useRef<"button" | "menu">("button");
  const conflictAction = useRef<HTMLButtonElement>(null);
  const actions: { mode: typeof mode; label: string }[] = [
    ...(vm.canDecide ? [{ mode: "decision" as const, label: "Record exception decision" }] : []),
    ...(vm.canPropose ? [{ mode: "proposal" as const, label: renewing ? "Renew exception" : "Propose exception" }] : []),
    ...(vm.canLinkRetest ? [{ mode: "retest" as const, label: "Choose verified retest" }] : []),
  ];
  const primaryAction = actions[0];
  const overflowActions = actions.slice(1);
  function open(next: typeof mode, source: "button" | "menu" = "button") {
    lastOpener.current = source;
    setMode(next);
    vm.openForm();
  }

  // A link from Needs attention (`renew=<exception>`) opens the renewal of that exception once it is renewable.
  useEffect(() => {
    if (deepLinked.current || historical || !renewing || vm.formOpen) return;
    if (renewalTarget(window.location.search) !== vm.renewsExceptionId) return;
    deepLinked.current = true;
    open("proposal");
  });

  useLayoutEffect(() => {
    if (opened.current && !showingForm) {
      const trigger = lastOpener.current === "menu" ? menuOpener.current : opener.current;
      (conflictAction.current ?? trigger ?? opener.current ?? heading.current)?.focus();
    }
    opened.current = Boolean(showingForm);
  }, [showingForm]);

  return (
    <VStack as="section" aria-labelledby={headingId} gap={3}>
      <div className="exception-governance-header">
        <Heading id={headingId} level={3} accessibilityLevel={historical ? 4 : 3} ref={heading} tabIndex={-1}
          className="exception-governance-heading">
          {historical ? "Historical exception governance" : "Exception governance"}
        </Heading>
        {canEdit && primaryAction && (
          <div className="exception-governance-actions">
            <span className="exception-governance-button">
              <Button ref={opener} label={primaryAction.label} variant="secondary" className="exception-action"
                onClick={() => open(primaryAction.mode, "button")} />
            </span>
            {overflowActions.length > 0 && (
              <span className="exception-governance-menu">
                <MoreMenu ref={menuOpener} label="More exception actions" alignment="end"
                  items={overflowActions.map((action) => ({
                    id: action.mode,
                    label: action.label,
                    onClick: () => open(action.mode, "menu"),
                  }))} />
              </span>
            )}
          </div>
        )}
      </div>
      {proposal && <ExceptionStateText state={proposal.state} proposedAt={proposal.proposedAt} expiresAt={proposal.expiresAt} />}
      {vm.status === "loading" && <Spinner label="Loading exception governance" />}
      {vm.status === "error" && (
        <Banner status="error" role="alert" title="Could not load exception governance"
          endContent={<Button label="Retry" variant="secondary" className="exception-action" onClick={() => void vm.reload()} />} />
      )}
      {vm.status === "unavailable" && (
        <Banner status="warning" role="alert" title="Exception access unavailable"
          endContent={<Button label="Retry" variant="secondary" className="exception-action"
            isDisabled={vm.rechecking} onClick={() => void vm.reload()} />} />
      )}
      {vm.conflict && (
        <Banner status="warning" role="alert"
          title={vm.conflict === "revision" ? "The evidence revision changed." : "The exception proposal changed."}
          endContent={<Button ref={conflictAction} variant="secondary" className="exception-action"
            label={vm.conflict === "revision" ? "Reload latest revision" : "Reload exception"}
            isDisabled={vm.status === "loading"} onClick={vm.conflict === "revision" ? reloadEvidence : () => void vm.reload()} />} />
      )}
      {proposal?.state === "undecidable" && <Text as="p" type="supporting" color="secondary">{undecidableNote}</Text>}
      {proposal && <ExceptionRecord proposal={proposal} narrow={narrow} />}
      {proposal?.verifiedRetest && <RetestSummary retest={proposal.verifiedRetest} narrow={narrow} />}
      {vm.data?.coveredBy && !proposal && <CoveredBy covering={vm.data.coveredBy} />}
      {vm.pendingElsewhere && <PendingElsewhere pending={vm.pendingElsewhere} canProposeLater={followsUp} />}
      {vm.status === "ready" && !proposal && !vm.data?.coveredBy && !vm.pendingElsewhere && (
        <Text as="p" type="supporting" color="secondary">{historical || vm.data?.eligible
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
      {showingForm && mode === "retest" && proposal && (
        <VerifiedRetestPicker access={access} checkId={checkId} busy={vm.saving} error={vm.error}
          onAccessError={vm.ownerAccessError} onCancel={vm.closeForm}
          onLink={(remediation) => void vm.save({ kind: "retest", exception: proposal, remediation })} />
      )}
      {showingForm && mode === "decision" && proposal && (
        <ExceptionDecisionForm proposal={proposal} notIndependent={vm.notIndependent} busy={vm.saving} error={vm.error}
          approverError={vm.approverError} save={(draft) => void vm.save(draft)} cancel={vm.closeForm} />
      )}
      {showingForm && mode === "proposal" && (
        <ExceptionForm access={access} renewsExceptionId={vm.renewsExceptionId}
          latestExpiresAt={vm.data?.latestExpiresAt} maximumMonths={vm.data?.maximumMonths} busy={vm.saving} error={vm.error}
          onOwnerAccessError={vm.ownerAccessError} save={(draft) => void vm.save(draft)} cancel={vm.closeForm} />
      )}
    </VStack>
  );
}
