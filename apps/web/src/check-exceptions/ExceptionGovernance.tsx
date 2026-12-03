import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useLayoutEffect, useMemo, useRef } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { LifecycleText } from "../ui/status/LifecycleText";
import { CheckTimestamp } from "../WorkspaceOverview";
import ExceptionForm from "./ExceptionForm";
import type { CheckException, ExceptionResponse, VerifiedRetest } from "./transport";
import { useCheckException } from "./useCheckException";
import VerifiedRetestPicker from "./VerifiedRetestPicker";
import "./check-exceptions.css";

const statusLabels: Record<CheckException["state"], string> = {
  pending: "Pending decision", approved: "Approved", rejected: "Rejected", expired: "Expired",
};

function ExceptionRecord({ proposal }: { proposal: CheckException }) {
  const { decision } = proposal;
  return (
    <VStack gap={3}>
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Owner"><Code>{proposal.ownerMemberId}</Code></MetadataListItem>
        <MetadataListItem label="Proposed by"><Code>{proposal.proposedByMemberId}</Code></MetadataListItem>
        <MetadataListItem label="Proposed"><CheckTimestamp value={proposal.proposedAt} /></MetadataListItem>
        <MetadataListItem label="Expires at (UTC)"><CheckTimestamp value={proposal.expiresAt} /></MetadataListItem>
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
            <MetadataListItem label="Recorded decision">{statusLabels[decision.decision]}</MetadataListItem>
            <MetadataListItem label="Decided by"><Code>{decision.decidedByMemberId}</Code></MetadataListItem>
            <MetadataListItem label="Decided"><CheckTimestamp value={decision.decidedAt} /></MetadataListItem>
            <MetadataListItem label="Decision rationale"><Text className="auditor-prose">{decision.reason}</Text></MetadataListItem>
          </>
        )}
      </MetadataList>
    </VStack>
  );
}

function RetestSummary({ retest }: { retest: VerifiedRetest }) {
  const headingId = useId();
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <Heading level={5} id={headingId}>Verified retest</Heading>
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Remediation"><Code>{retest.remediationId}</Code></MetadataListItem>
        <MetadataListItem label="Proof check"><Code className="auditor-digest">{retest.proofCheckId}</Code></MetadataListItem>
        <MetadataListItem label="Scheduled run"><Code>{retest.proofRunId}</Code></MetadataListItem>
        <MetadataListItem label="Proof evidence revision"><Code className="auditor-digest">{retest.proofEvidenceRevisionDigest}</Code></MetadataListItem>
        <MetadataListItem label="Observed"><CheckTimestamp value={retest.observedAt} /></MetadataListItem>
        <MetadataListItem label="Verified by"><Code>{retest.verifiedByMemberId}</Code></MetadataListItem>
        <MetadataListItem label="Verified"><CheckTimestamp value={retest.verifiedAt} /></MetadataListItem>
        <MetadataListItem label="Linked by"><Code>{retest.linkedByMemberId}</Code></MetadataListItem>
        <MetadataListItem label="Linked"><CheckTimestamp value={retest.linkedAt} /></MetadataListItem>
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
  const { workspaceId, memberId, role } = access;
  const scope = useMemo(() => ({
    access: { workspaceId, memberId, role }, checkId, digest, expectedExceptionId,
  }), [workspaceId, memberId, role, checkId, digest, expectedExceptionId]);
  const vm = useCheckException(scope, revalidateSession, onCheckUnavailable, historical, initial);
  const proposal = vm.data?.exception;
  const canEdit = vm.canPropose || vm.canDecide || vm.canLinkRetest;
  const showingForm = vm.formOpen && canEdit;
  const headingId = useId();
  const opened = useRef(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const conflictAction = useRef<HTMLButtonElement>(null);
  const actionLabel = vm.canLinkRetest ? "Choose verified retest" : vm.canDecide ? "Record exception decision" : "Propose exception";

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
        {proposal && <LifecycleText kind="exception" state={proposal.state} />}
      </HStack>
      {vm.status === "loading" && <Spinner label="Loading exception governance" />}
      {vm.status === "error" && (
        <Banner status="error" role="alert" title="Could not load exception governance"
          endContent={<Button label="Retry exception" variant="secondary" className="exception-action" onClick={() => void vm.reload()} />} />
      )}
      {vm.status === "unavailable" && (
        <Banner status="warning" role="alert" title="Exception access unavailable"
          endContent={<Button label="Retry exception" variant="secondary" className="exception-action"
            isDisabled={vm.rechecking} onClick={() => void vm.reload()} />} />
      )}
      {vm.conflict && (
        <Banner status="warning" role="alert"
          title={vm.conflict === "revision" ? "The evidence revision changed." : "The exception proposal changed."}
          endContent={<Button ref={conflictAction} variant="secondary" className="exception-action"
            label={vm.conflict === "revision" ? "Reload latest revision" : "Reload exception"}
            isDisabled={vm.status === "loading"} onClick={vm.conflict === "revision" ? reloadEvidence : () => void vm.reload()} />} />
      )}
      {vm.confirmation && <Text as="p" role="status">{vm.confirmation}</Text>}
      {proposal && <ExceptionRecord proposal={proposal} />}
      {proposal?.verifiedRetest && <RetestSummary retest={proposal.verifiedRetest} />}
      {vm.status === "ready" && !proposal && (
        <Text as="p" type="supporting" color="secondary">{historical || vm.data?.eligible
          ? "No exception proposal recorded."
          : "Exception proposals are unavailable for this evidence revision."}</Text>
      )}
      {canEdit && !showingForm && (
        <VStack hAlign="start">
          <Button ref={opener} label={actionLabel} variant="secondary" className="exception-action" onClick={vm.openForm} />
        </VStack>
      )}
      {showingForm && vm.canLinkRetest && proposal && (
        <VerifiedRetestPicker access={access} checkId={checkId} busy={vm.saving} error={vm.error}
          onAccessError={vm.ownerAccessError} onCancel={vm.closeForm}
          onLink={(remediation) => void vm.save({ kind: "retest", exception: proposal, remediation })} />
      )}
      {showingForm && !vm.canLinkRetest && (
        <ExceptionForm access={access} proposal={proposal} busy={vm.saving} error={vm.error}
          onOwnerAccessError={vm.ownerAccessError} save={(draft) => void vm.save(draft)} cancel={vm.closeForm} />
      )}
    </VStack>
  );
}
