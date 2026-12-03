import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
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
import PolicyHistory from "./PolicyHistory";
import PolicyRevisionView, { PolicyPublication } from "./PolicyRevisionView";
import { policyStateLabel, type PolicyDetail } from "./transport";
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

  return (
    <VStack gap={4}>
      <Heading level={2} ref={heading} tabIndex={-1}>{policy.title}</Heading>
      <VStack as="section" aria-labelledby="current-policy-heading" gap={3}>
        <Heading level={3} id="current-policy-heading">Current policy revision</Heading>
        {action === "revise" ? (
          <PolicyDraftForm initial={currentRevision} busy={writing} error={error} onCancel={vm.cancel}
            onSave={(draft) => vm.submit({ kind: "revise", base: currentRevision, draft })} />
        ) : action === "review" ? (
          <PolicyReviewForm {...activeForm} onSave={(review) => vm.submit({ kind: "review", base: currentRevision, review })} />
        ) : action === "publish" ? (
          <PolicyPublishConfirmation {...activeForm} onPublish={() => vm.submit({ kind: "publish", base: currentRevision })} />
        ) : (
          <>
            <PolicyRevisionView revision={currentRevision} />
            <HStack gap={2} wrap="wrap">
              <Button label="New draft revision" variant="secondary" isDisabled={!vm.canChoose}
                ref={(button) => { references.current.revise = button; }} onClick={() => vm.start("revise")} />
              {policy.currentState === "draft" && (
                <Button label="Review revision" variant="secondary" isDisabled={!vm.canChoose}
                  ref={(button) => { references.current.review = button; }} onClick={() => vm.start("review")} />
              )}
              {policy.currentState === "approved" && (
                <Button label="Publish revision" variant="primary" isDisabled={!vm.canChoose}
                  ref={(button) => { references.current.publish = button; }} onClick={() => vm.start("publish")} />
              )}
            </HStack>
          </>
        )}
      </VStack>
      <Divider />
      <VStack as="section" aria-labelledby="latest-published-policy-heading" gap={3}>
        <Heading level={3} id="latest-published-policy-heading">Latest published revision</Heading>
        {lastPublishedRevision ? (lastPublishedRevision.revision === currentRevision.revision ? (
          <VStack gap={1}>
            <Text type="supporting">Revision {lastPublishedRevision.revision}</Text>
            <PolicyPublication revision={lastPublishedRevision} />
          </VStack>
        ) : <PolicyRevisionView revision={lastPublishedRevision} />) : (
          <Text as="p" color="secondary">No revision has been published.</Text>
        )}
        {lastPublishedRevision && (
          <PolicyAcknowledgements key={lastPublishedRevision.revision} access={access} revision={lastPublishedRevision} onScopeError={vm.rejectScope} />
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
              <Text type="supporting">
                Revision {policy.currentRevision} · {policyStateLabel(policy.currentState)}
                {policy.latestPublishedRevision !== null ? ` · Published revision ${policy.latestPublishedRevision}` : ""}
              </Text>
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
