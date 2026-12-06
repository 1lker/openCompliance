import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { evidenceHref } from "../overview-workflow/workflowState";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { DueText } from "../ui/status/DueText";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import { decidedAsLabel, NO_INDEPENDENT_APPROVER, singleOperatorText } from "./approvalMark";
import { CoveredBy, CoveredRuns } from "./ExceptionCoverage";
import ExceptionDecisionForm from "./ExceptionDecisionForm";
import ExceptionForm from "./ExceptionForm";
import { renewalTarget } from "./route";
import type { CheckException, ExceptionResponse, VerifiedRetest } from "./transport";
import { useCheckException } from "./useCheckException";
import { useEarlierExceptions } from "./useEarlierExceptions";
import VerifiedRetestPicker from "./VerifiedRetestPicker";
import { reachesSection } from "../workspace-session/capabilities";
import "./check-exceptions.css";

const decisionLabels: Record<"approved" | "rejected", string> = { approved: "Approved", rejected: "Rejected" };
const undecidableNote = "The evidence it was proposed on changed. A new proposal is the way forward.";
const undecidableProposeNote = "The evidence it was proposed on changed. Use Propose exception below to make a new proposal.";

/** One exception's facts and its decision, read-only: the check's own exception, or the one an auditor reads in an engagement. */
export function ExceptionRecord({ proposal }: { proposal: CheckException }) {
  const { decision } = proposal;
  const expiry = expiryLabel(proposal.state);
  return (
    <VStack gap={3}>
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Owner"><MemberPerson person={proposal.owner} /></MetadataListItem>
        <MetadataListItem label="Proposed by"><MemberPerson person={proposal.proposedBy} /></MetadataListItem>
        <MetadataListItem label="Proposed"><DateText value={proposal.proposedAt} withTime /></MetadataListItem>
        {expiry && <MetadataListItem label={expiry}><DateText value={proposal.expiresAt} withTime /></MetadataListItem>}
        {proposal.riskTitle && (
          <MetadataListItem label="Accepted risk"><Text weight="semibold">{proposal.riskTitle}</Text></MetadataListItem>
        )}
        <MetadataListItem label="Proposal rationale"><Text className="auditor-prose">{proposal.reason}</Text></MetadataListItem>
        {proposal.compensatingControl && (
          <MetadataListItem label="Compensating control">
            <VStack gap={1}>
              <Text weight="semibold">{proposal.compensatingControl.controlTitle}</Text>
              <Text type="supporting">Control revision {proposal.compensatingControl.controlRevision}</Text>
            </VStack>
          </MetadataListItem>
        )}
        {decision && (
          <>
            <MetadataListItem label="Recorded decision">{decisionLabels[decision.decision]}</MetadataListItem>
            <MetadataListItem label="Decided by">
              <VStack gap={1}>
                <MemberPerson person={decision.decidedBy} secondary={decidedAsLabel(decision.decidedAs)} inline />
                {decision.singleOperator && <Text as="p" type="supporting" weight="semibold">{singleOperatorText(proposal)}</Text>}
              </VStack>
            </MetadataListItem>
            <MetadataListItem label="Decided"><DateText value={decision.decidedAt} withTime /></MetadataListItem>
            <MetadataListItem label="Decision rationale"><Text className="auditor-prose">{decision.reason}</Text></MetadataListItem>
          </>
        )}
      </MetadataList>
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
      <Heading level={5} id={headingId}>Earlier exceptions</Heading>
      <List aria-labelledby={headingId} density="compact" className="exception-renewal-chain">
        {items.map((item) => {
          const expiry = item.state === "expired" ? null : expiryLabel(item.state);
          return (
            <ListItem key={item.id} label={<ExceptionStateText state={item.state} proposedAt={item.proposedAt} expiresAt={item.expiresAt} />}
              description={(
                <VStack gap={1}>
                  <HStack gap={3} wrap="wrap">
                    <Text type="supporting" color="secondary">Proposed <DateText value={item.proposedAt} /></Text>
                    {expiry && <Text type="supporting" color="secondary">{expiry} <DateText value={item.expiresAt} /></Text>}
                    {item.riskTitle && <Text type="supporting" color="secondary">Risk {item.riskTitle}</Text>}
                    {item.decision?.singleOperator && <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>}
                  </HStack>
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
      <Heading level={5} id={headingId}>Exception waiting for a decision</Heading>
      <Text as="p">
        An exception for this rule and target, proposed on another run, is waiting for an approver&apos;s decision.
        {canProposeLater && " You can propose or renew one after it is decided."}
      </Text>
      <HStack gap={3} wrap="wrap" vAlign="center">
        <ExceptionStateText state={pending.state} proposedAt={pending.proposedAt} expiresAt={pending.expiresAt} />
        <DueText date={pending.expiresAt} state="none" prefix={expiryLabel(pending.state) ?? undefined} />
      </HStack>
      {pending.checkId && <Link href={evidenceHref(pending.checkId)} hasUnderline>Open the exception</Link>}
    </VStack>
  );
}

function RetestSummary({ retest }: { retest: VerifiedRetest }) {
  const headingId = useId();
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <Heading level={5} id={headingId}>Verified retest</Heading>
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Remediation"><Identifier value={retest.remediationId} label="remediation" /></MetadataListItem>
        <MetadataListItem label="Proof check"><Identifier value={retest.proofCheckId} label="proof check" /></MetadataListItem>
        <MetadataListItem label="Scheduled run"><Identifier value={retest.proofRunId} label="scheduled run" /></MetadataListItem>
        <MetadataListItem label="Proof revision fingerprint">
          <Identifier value={retest.proofEvidenceRevisionDigest} label="proof revision fingerprint" />
        </MetadataListItem>
        <MetadataListItem label="Observed"><DateText value={retest.observedAt} withTime /></MetadataListItem>
        <MetadataListItem label="Verified by"><MemberPerson person={retest.verifiedBy} /></MetadataListItem>
        <MetadataListItem label="Verified"><DateText value={retest.verifiedAt} withTime /></MetadataListItem>
        <MetadataListItem label="Linked by"><MemberPerson person={retest.linkedBy} /></MetadataListItem>
        <MetadataListItem label="Linked"><DateText value={retest.linkedAt} withTime /></MetadataListItem>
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
  const opened = useRef(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const conflictAction = useRef<HTMLButtonElement>(null);
  const actions: { mode: typeof mode; label: string }[] = [
    ...(vm.canDecide ? [{ mode: "decision" as const, label: "Record exception decision" }] : []),
    ...(vm.canPropose ? [{ mode: "proposal" as const, label: renewing ? "Renew exception" : "Propose exception" }] : []),
    ...(vm.canLinkRetest ? [{ mode: "retest" as const, label: "Choose verified retest" }] : []),
  ];
  function open(next: typeof mode) {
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
    if (opened.current && !showingForm) (conflictAction.current ?? opener.current ?? heading.current)?.focus();
    opened.current = Boolean(showingForm);
  }, [showingForm]);

  return (
    <VStack as="section" aria-labelledby={headingId} gap={3}>
      <HStack gap={2} wrap="wrap" vAlign="center">
        <Heading id={headingId} level={historical ? 5 : 4} ref={heading} tabIndex={-1}>
          {historical ? "Historical exception governance" : "Exception governance"}
        </Heading>
        {proposal && <ExceptionStateText state={proposal.state} proposedAt={proposal.proposedAt} expiresAt={proposal.expiresAt} />}
      </HStack>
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
      {proposal && <ExceptionRecord proposal={proposal} />}
      {proposal?.verifiedRetest && <RetestSummary retest={proposal.verifiedRetest} />}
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
      {canEdit && !showingForm && (
        <HStack gap={2} wrap="wrap">
          {actions.map((action, index) => (
            <Button key={action.mode} ref={index === 0 ? opener : undefined} label={action.label}
              variant={index === 0 && proposal?.state === "expired" ? "primary" : "secondary"} className="exception-action"
              onClick={() => open(action.mode)} />
          ))}
        </HStack>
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
