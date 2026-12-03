import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { Drawer } from "@astryxdesign/core/Drawer";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import PolicyAcknowledgements from "../policy-acknowledgements/PolicyAcknowledgements";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { WorkspacePending } from "../WorkspaceFeedback";
import { PolicyPublishConfirmation, PolicyReviewForm } from "./PolicyDecisionForm";
import PolicyDraftForm from "./PolicyDraftForm";
import PolicyComparison from "./PolicyComparison";
import PolicyHistory from "./PolicyHistory";
import PolicyRevisionView, { PolicyApproval, PolicyPublication } from "./PolicyRevisionView";
import PolicyStatus, { PolicyDate } from "./PolicyStatus";
import { policyExportPath, type Policy, type PolicyDetail } from "./transport";
import "./policies.css";
import { usePolicyLibrary, type PolicyAction } from "./usePolicyLibrary";

type ViewModel = ReturnType<typeof usePolicyLibrary>;

function PolicyDetails({ access, detail, vm }: { access: WorkspaceAccess; detail: PolicyDetail; vm: ViewModel }) {
  const { policy, currentRevision, lastPublishedRevision } = detail;
  const { action, error, writing } = vm;
  const [showHistory, setShowHistory] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const references = useRef<Partial<Record<PolicyAction, HTMLButtonElement | null>>>({});
  const prior = useRef<PolicyAction | undefined>(undefined);
  useLayoutEffect(() => { heading.current?.focus(); }, [detail]);
  useLayoutEffect(() => {
    if (!action && prior.current) (references.current[prior.current] ?? heading.current)?.focus();
    prior.current = action;
  }, [action]);
  const activeForm = { revision: currentRevision, busy: writing, error, onCancel: vm.cancel };
  const { inForceRevision } = detail;
  const state = currentRevision.state;
  const approved = currentRevision.review?.decision === "approved";
  const formLabel = action === "revise" ? "New draft revision" : action === "review" ? "Review policy revision" : "Confirm policy schedule";

  return (
    <VStack gap={4}>
      <HStack gap={3} wrap="wrap" hAlign="between" vAlign="center">
        <VStack gap={1}>
          <Heading level={2} ref={heading} tabIndex={-1}>{policy.title}</Heading>
          <PolicyStatus state={policy.currentState} revision={policy.currentRevision} />
        </VStack>
        <HStack gap={2} wrap="wrap">
          {state === "draft" && (
            <Button label="Submit for review" variant="secondary" isDisabled={!vm.canChoose}
              onClick={() => vm.submit({ kind: "submit", base: currentRevision })} />
          )}
          {(state === "draft" || state === "in_review") && (
            <Button label="Review revision" variant="primary" isDisabled={!vm.canChoose}
              ref={(button) => { references.current.review = button; }} onClick={() => vm.start("review")} />
          )}
          {state === "approved" && !currentRevision.publication && (
            <Button label="Schedule revision" variant="primary" isDisabled={!vm.canChoose}
              ref={(button) => { references.current.publish = button; }} onClick={() => vm.start("publish")} />
          )}
          <Button label="New draft revision" variant="secondary" isDisabled={!vm.canChoose || policy.retiredAt !== null}
            ref={(button) => { references.current.revise = button; }} onClick={() => vm.start("revise")} />
          {approved && (
            <Link href={policyExportPath(currentRevision)} download>Export revision {currentRevision.revision}</Link>
          )}
        </HStack>
      </HStack>
      <MetadataList>
        <MetadataListItem label="Owner"><Code>{policy.ownerMemberId}</Code></MetadataListItem>
        <MetadataListItem label="In force">
          {policy.inForceRevision === null ? "No revision in force"
            : <>Revision {policy.inForceRevision} since <PolicyDate value={policy.effectiveFrom} missing="" /></>}
        </MetadataListItem>
        <MetadataListItem label="Next review">
          <PolicyReviewDate policy={policy} />
        </MetadataListItem>
        <MetadataListItem label="Review interval">
          {policy.reviewIntervalMonths === null ? "Not set" : `${policy.reviewIntervalMonths} months`}
        </MetadataListItem>
      </MetadataList>
      <Drawer isOpen={Boolean(action)} label={formLabel} purpose="form" side="end"
        onOpenChange={(open) => { if (!open) vm.cancel(); }}>
        {action === "revise" ? (
          <PolicyDraftForm initial={currentRevision} busy={writing} error={error} onCancel={vm.cancel}
            onSave={(draft, change) => change && vm.submit({ kind: "revise", base: currentRevision, draft, change })} />
        ) : action === "review" ? (
          <PolicyReviewForm {...activeForm} memberId={access.memberId}
            onSave={(review) => vm.submit({ kind: "review", base: currentRevision, review })} />
        ) : action === "publish" ? (
          <PolicyPublishConfirmation {...activeForm} onPublish={() => vm.submit({ kind: "publish", base: currentRevision })} />
        ) : null}
      </Drawer>
      {error && !action && <Banner status="error" role="alert" title={error} />}
      <VStack as="section" aria-labelledby="current-policy-heading" gap={3}>
        <Heading level={3} id="current-policy-heading">Current revision</Heading>
        <PolicyRevisionView revision={currentRevision} />
      </VStack>
      {inForceRevision && inForceRevision.revision !== currentRevision.revision && (
        <>
          <Divider />
          <PolicyComparison access={access} policyId={policy.id} from={inForceRevision.revision} to={currentRevision.revision}
            onScopeError={vm.rejectScope} />
          <VStack as="section" aria-labelledby="in-force-policy-heading" gap={3}>
            <Heading level={3} id="in-force-policy-heading">Revision in force</Heading>
            <PolicyRevisionView revision={inForceRevision} />
          </VStack>
        </>
      )}
      {inForceRevision && inForceRevision.revision === currentRevision.revision && (
        <VStack gap={1}>
          <PolicyApproval revision={inForceRevision} />
          <PolicyPublication revision={inForceRevision} />
        </VStack>
      )}
      <Divider />
      <VStack as="section" aria-labelledby="latest-published-policy-heading" gap={3}>
        <Heading level={3} id="latest-published-policy-heading">Acknowledgements</Heading>
        {lastPublishedRevision ? (
          <PolicyAcknowledgements key={lastPublishedRevision.revision} access={access} revision={lastPublishedRevision} onScopeError={vm.rejectScope} />
        ) : (
          <Text as="p" color="secondary">Acknowledgements open once a revision is approved with an effective date.</Text>
        )}
      </VStack>
      <VStack hAlign="start">
        <Button label={showHistory ? "Hide policy history" : "View policy history"} variant="secondary" isDisabled={Boolean(action)}
          aria-expanded={showHistory} aria-controls={showHistory ? "policy-history" : undefined} onClick={() => setShowHistory((visible) => !visible)} />
      </VStack>
      {showHistory && (
        <VStack id="policy-history">
          <PolicyHistory access={access} policyId={policy.id} latestPublishedRevision={lastPublishedRevision?.revision}
            onAccessError={vm.rejectScope} />
        </VStack>
      )}
    </VStack>
  );
}

function PolicyReviewDate({ policy }: { policy: Policy }) {
  if (policy.inForceRevision === null) return "No review date";
  return policy.reviewDue
    ? <>Overdue · due <PolicyDate value={policy.nextReviewOn} missing="" /></>
    : <PolicyDate value={policy.nextReviewOn} missing="No review date" />;
}

export default function PolicyLibrary({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = usePolicyLibrary(access, onAccessChange);
  const { panel, records } = vm;
  const newButton = useRef<HTMLButtonElement>(null);
  const prior = useRef(panel.kind);
  const cursor = records.page?.nextBefore ?? null;
  const selectedId = panel.kind === "ready" ? panel.detail.policy.id : "id" in panel ? panel.id : undefined;
  const receipt = "receipt" in panel ? panel.receipt : undefined;
  useLayoutEffect(() => {
    if (prior.current === "new" && panel.kind === "closed") newButton.current?.focus();
    prior.current = panel.kind;
  }, [panel.kind]);

  if (records.status === "unavailable") return <EmptyState title="Policies unavailable" headingLevel={2} />;
  if (!records.page && records.status === "loading") return <WorkspacePending view="policies" />;

  return (
    <VStack gap={4} style={{ overflowWrap: "anywhere", minWidth: 0 }}>
      {panel.kind !== "new" && (
        <VStack hAlign="start">
          <Button label="New policy" variant="primary" ref={newButton} isDisabled={!vm.canChoose} onClick={vm.create} />
        </VStack>
      )}
      {vm.announcement && <Text as="p" role="status">{vm.announcement}</Text>}
      {records.page?.items.length ? (
        <List aria-label="Policy library" density="compact" hasDividers>
          {records.page.items.map((policy) => (
            <ListItem key={policy.id} label={(
              <Button label={policy.title} aria-current={selectedId === policy.id ? "true" : undefined}
                variant={selectedId === policy.id ? "secondary" : "ghost"} isDisabled={!vm.canChoose}
                style={{ textAlign: "start", whiteSpace: "normal", maxWidth: "100%", height: "auto", minHeight: "var(--spacing-11)" }}
                onClick={() => vm.select(policy)}>
                <Text type="label" weight="semibold" style={{ overflowWrap: "anywhere" }}>{policy.title}</Text>
              </Button>
            )} description={(
              <VStack gap={1}>
                <PolicyStatus state={policy.currentState} revision={policy.currentRevision} />
                <Text type="supporting">
                  Owner <Code>{policy.ownerMemberId}</Code>
                  {policy.inForceRevision !== null ? ` · In force: revision ${policy.inForceRevision}` : ""}
                  {" · Next review "}<PolicyReviewDate policy={policy} />
                </Text>
              </VStack>
            )} />
          ))}
        </List>
      ) : records.page && panel.kind === "closed" && <EmptyState title="No policies yet" headingLevel={2} />}
      <ScopePageActions label="policies" status={records.status} hasOlder={cursor !== null}
        disabled={vm.writing || receipt !== undefined || panel.kind === "new" || Boolean(vm.action)} load={() => void records.load(cursor)} />
      {panel.kind === "new" && (
        <PolicyDraftForm busy={vm.writing} error={vm.error} onCancel={vm.cancel} onSave={(draft) => vm.submit({ kind: "create", draft })} />
      )}
      {panel.kind === "loading" && (receipt ? (
        <Banner status="info" role="status" title={receipt.message} description="Loading the current policy." />
      ) : <Spinner label="Loading policy" />)}
      {panel.kind === "error" && (
        <Banner status={receipt ? "warning" : "error"} role="alert" title={receipt ? receipt.message : "Could not load the policy."}
          description={receipt ? "Could not load the current policy. Retry the read to continue." : undefined}
          endContent={<Button label="Retry loading policy" variant="secondary" onClick={vm.retry} />} />
      )}
      {panel.kind === "stale" && (
        <Banner status="warning" role="alert" title="The policy revision changed."
          description="Load the current policy before continuing."
          endContent={<Button label="Reload current policy" variant="secondary" onClick={vm.retry} />} />
      )}
      {panel.kind === "ready" && (
        <>
          <Divider />
          <PolicyDetails key={`${panel.detail.policy.id}:${panel.detail.policy.currentRevision}`} detail={panel.detail} access={access} vm={vm} />
        </>
      )}
    </VStack>
  );
}
