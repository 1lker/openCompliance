import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import PolicyAcknowledgements from "../policy-acknowledgements/PolicyAcknowledgements";
import { DateText } from "../ui/DateText";
import { PolicyDate } from "./dates";
import { PolicyPublishConfirmation, PolicyReviewForm } from "./PolicyDecisionForm";
import PolicyComparison from "./PolicyComparison";
import PolicyControls from "./PolicyControls";
import PolicyDraftForm from "./PolicyDraftForm";
import PolicyHistory from "./PolicyHistory";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import PolicyRevisionView from "./PolicyRevisionView";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import { policyExportPath, type PolicyDetail } from "./transport";
import type { usePolicyLibrary, PolicyAction } from "./usePolicyLibrary";

type ViewModel = ReturnType<typeof usePolicyLibrary>;
type Section = "revision" | "controls" | "acknowledgements" | "history";
type Main = { label: string; action: PolicyAction | "submit" | "revise" };

function mainAction(detail: PolicyDetail): Main {
  const { currentRevision } = detail;
  if (currentRevision.state === "in_review") return { label: "Review revision", action: "review" };
  if (currentRevision.state === "draft") return { label: "Submit for review", action: "submit" };
  if (currentRevision.state === "approved" && !currentRevision.publication) return { label: "Schedule revision", action: "publish" };
  return { label: "New draft revision", action: "revise" };
}

export default function PolicyRecord({ access, detail, vm, onAccessChange, notice }: {
  access: WorkspaceAccess; detail: PolicyDetail; vm: ViewModel; onAccessChange: (error?: ApiError) => void;
  /** A banner about how the policy came to be, shown while no refusal or failure takes its place. */
  notice?: ReactNode;
}) {
  const { policy, currentRevision, lastPublishedRevision, inForceRevision } = detail;
  const { action, error } = vm;
  const [tab, setTab] = useState<Section>("revision");
  const heading = useRef<HTMLHeadingElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  const prior = useRef<PolicyAction | undefined>(undefined);
  useLayoutEffect(() => { heading.current?.focus(); }, [detail]);
  useLayoutEffect(() => {
    if (!action && prior.current) (opener.current ?? heading.current)?.focus();
    prior.current = action;
  }, [action]);

  const approved = currentRevision.review?.decision === "approved";
  const main = mainAction(detail);
  const disabled = !vm.canChoose;
  const retired = policy.retiredAt !== null;

  function run(next: Main["action"], event?: { currentTarget: HTMLElement }) {
    opener.current = event?.currentTarget ?? opener.current;
    if (next === "submit") vm.submit({ kind: "submit", base: currentRevision });
    else vm.start(next === "revise" ? "revise" : next);
  }

  const items: DropdownMenuOption[] = [];
  if (main.action !== "review" && (currentRevision.state === "draft")) {
    items.push({ label: "Review revision", isDisabled: disabled, onClick: () => run("review") });
  }
  if (main.action !== "revise") {
    items.push({ label: "New draft revision", isDisabled: disabled || retired, onClick: () => run("revise") });
  }
  if (approved) items.push({ label: `Export revision ${currentRevision.revision}`, href: policyExportPath(currentRevision) });

  return (
    <VStack gap={4}>
      <HStack gap={3} wrap="wrap" justify="between" vAlign="center" className="policy-record-header">
        <HStack gap={3} wrap="wrap" vAlign="center">
          <Heading level={2} ref={heading} tabIndex={-1} className="policy-record-title">{policy.title}</Heading>
          <PolicyStatus state={policy.currentState} revision={policy.currentRevision} />
        </HStack>
        <HStack gap={2} vAlign="center">
          <Button label={main.label} variant="primary" isDisabled={disabled || (main.action === "revise" && retired)} onClick={(event) => run(main.action, event)} />
          {items.length > 0 && <MoreMenu label="More policy actions" items={items} />}
        </HStack>
      </HStack>
      <div className="policy-strip">
        <MetadataList orientation="horizontal" columns="multi">
          <MetadataListItem label="Owner"><MemberPerson person={policy.owner} /></MetadataListItem>
          <MetadataListItem label="In force">
            {policy.inForceRevision === null ? "Nothing in force yet"
              : <>Revision {policy.inForceRevision} since <PolicyDate value={policy.effectiveFrom} missing="" /></>}
          </MetadataListItem>
          <MetadataListItem label="Next review">
            <PolicyNextReview policy={policy} />
            {policy.reviewIntervalMonths !== null && <Text as="span" type="supporting" color="secondary"> · every {policy.reviewIntervalMonths} months</Text>}
          </MetadataListItem>
          <MetadataListItem label="Latest revision">
            <Text as="span" hasTabularNumbers>
              Revision {currentRevision.revision} by <bdi>{personInSentence(currentRevision.createdBy ?? currentRevision.createdByMemberId)}</bdi>,{" "}
              <DateText value={currentRevision.createdAt} withTime />
            </Text>
          </MetadataListItem>
        </MetadataList>
      </div>
      {error && !action && <Banner status="error" role="alert" title={error} />}
      {notice && !error && !vm.refusal && !action && notice}
      {vm.refusal && !action && (
        <Banner status="error" role="alert" collapsible={false}
          title={vm.refusal.length === 1 ? "A placeholder is still in this draft." : `${vm.refusal.length} placeholders are still in this draft.`}
          description={(
            <VStack gap={2}>
              <Text as="p">It cannot be submitted for review until each one is replaced. Replace them in a new draft revision, then submit again.</Text>
              <List aria-label="Placeholders still in the draft" density="compact">
                {vm.refusal.map((placeholder) => <ListItem key={placeholder} label={<Text dir="auto">{placeholder}</Text>} />)}
              </List>
            </VStack>
          )}
          endContent={<Button label="New draft revision" variant="secondary" isDisabled={disabled || retired} onClick={(event) => run("revise", event)} />} />
      )}
      <PolicyFormDrawers access={access} detail={detail} vm={vm} />
      <VStack gap={3}>
        <TabList value={tab} onChange={(value) => setTab(value as Section)} hasDivider aria-label="Policy sections">
          <Tab value="revision" label="Revision" />
          <Tab value="controls" label="Controls" />
          <Tab value="acknowledgements" label="Acknowledgements" />
          <Tab value="history" label="History" />
        </TabList>
        {tab === "revision" && (
          <VStack as="section" aria-label="Current revision" gap={4}>
            <PolicyRevisionView revision={currentRevision} />
            {inForceRevision && inForceRevision.revision !== currentRevision.revision && (
              <PolicyComparison access={access} policyId={policy.id} from={inForceRevision.revision} to={currentRevision.revision}
                onScopeError={vm.rejectScope} />
            )}
          </VStack>
        )}
        {tab === "controls" && (
          <PolicyControls access={access} policy={policy} canWrite={!disabled} onAccessChange={onAccessChange} />
        )}
        {tab === "acknowledgements" && (
          <VStack as="section" aria-label="Acknowledgements" gap={3}>
            {lastPublishedRevision ? (
              <PolicyAcknowledgements key={lastPublishedRevision.revision} access={access} revision={lastPublishedRevision} onScopeError={vm.rejectScope} />
            ) : (
              <Text as="p" color="secondary">Acknowledgements open once a revision is approved with an effective date.</Text>
            )}
          </VStack>
        )}
        {tab === "history" && (
          <PolicyHistory access={access} policyId={policy.id} latestPublishedRevision={lastPublishedRevision?.revision}
            onAccessError={vm.rejectScope} />
        )}
      </VStack>
    </VStack>
  );
}

function PolicyFormDrawers({ access, detail, vm }: { access: WorkspaceAccess; detail: PolicyDetail; vm: ViewModel }) {
  const { currentRevision } = detail;
  const { action, error, writing } = vm;
  if (action === "revise") {
    return <PolicyDraftForm initial={currentRevision} busy={writing} error={error} onCancel={vm.cancel}
      onSave={(draft, change) => change && vm.submit({ kind: "revise", base: currentRevision, draft, change })} />;
  }
  if (action === "review") {
    return <PolicyReviewForm revision={currentRevision} busy={writing} error={error} onCancel={vm.cancel} memberId={access.memberId}
      onSave={(review) => vm.submit({ kind: "review", base: currentRevision, review })} />;
  }
  if (action === "publish") {
    return <PolicyPublishConfirmation revision={currentRevision} busy={writing} error={error} onCancel={vm.cancel}
      onPublish={() => vm.submit({ kind: "publish", base: currentRevision })} />;
  }
  return null;
}
