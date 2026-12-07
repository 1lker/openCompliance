import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import PolicyAcknowledgements from "../policy-acknowledgements/PolicyAcknowledgements";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, Page, PageHeaderMenu, Region } from "../ui/layout";
import { PolicyDate } from "./dates";
import PlaceholderRefusal from "./PlaceholderRefusal";
import PolicyComparison from "./PolicyComparison";
import PolicyControls from "./PolicyControls";
import { PolicyPublishConfirmation, PolicyReviewForm } from "./PolicyDecisionForm";
import PolicyDraftForm from "./PolicyDraftForm";
import PolicyHistory from "./PolicyHistory";
import PolicyRevisionView from "./PolicyRevisionView";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import { policyExportPath, type PolicyDetail } from "./transport";
import type { PolicyAction, usePolicyLibrary } from "./usePolicyLibrary";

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

export default function PolicyRecord({ access, detail, vm, breadcrumbs, onAccessChange, notice }: {
  access: WorkspaceAccess;
  detail: PolicyDetail;
  vm: ViewModel;
  breadcrumbs: ReactNode;
  onAccessChange: (error?: ApiError) => void;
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
    // The opener may be gone: the refusal banner's button unmounts as the drawer opens.
    if (!action && prior.current) (opener.current?.isConnected ? opener.current : heading.current)?.focus();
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

  const sameAsInForce = policy.inForceRevision !== null && policy.inForceRevision === currentRevision.revision;
  const facts = (
    <ContentStack as="section" aria-label="Policy facts">
      <Facts
        placement="page"
        items={[
          { label: "Status", value: <PolicyStatus state={policy.currentState} /> },
          { label: "Owner", value: <MemberPerson person={policy.owner} /> },
          {
            label: sameAsInForce ? "Effective from" : "In force",
            value: policy.inForceRevision === null ? "Nothing in force yet"
              : sameAsInForce ? <PolicyDate value={policy.effectiveFrom} missing="" />
              : <>Revision {policy.inForceRevision} since <PolicyDate value={policy.effectiveFrom} missing="" /></>,
          },
          {
            label: "Next review",
            value: (
              <>
                <PolicyNextReview policy={policy} />
                {policy.reviewIntervalMonths !== null && (
                  <Text as="span" type="supporting" color="secondary"> · every {policy.reviewIntervalMonths} months</Text>
                )}
              </>
            ),
          },
          {
            label: "Latest revision",
            value: (
              <Text as="span" hasTabularNumbers>
                Revision {currentRevision.revision} by <bdi>{personInSentence(currentRevision.createdBy ?? currentRevision.createdByMemberId)}</bdi>,{" "}
                <DateText value={currentRevision.createdAt} withTime />
              </Text>
            ),
          },
        ]}
      />
    </ContentStack>
  );

  const tabs = (
    <TabList value={tab} onChange={(value) => setTab(value as Section)} aria-label="Policy sections">
      <Tab value="revision" label="Revision" />
      <Tab value="controls" label="Controls" />
      <Tab value="acknowledgements" label="Acknowledgements" />
      <Tab value="history" label="History" />
    </TabList>
  );

  const pageNotice = !action && (error || vm.refusal || notice) ? (
    <>
      {error && <Banner status="error" role="alert" title={error} />}
      {notice && !error && !vm.refusal && notice}
      {vm.refusal && (
        <PlaceholderRefusal placeholders={vm.refusal} subject="draft" isOpen
          description="It cannot be submitted for review until each one is replaced in a new draft revision."
          endContent={<Button label="New draft revision" variant="secondary" isDisabled={disabled || retired} onClick={(event) => run("revise", event)} />} />
      )}
    </>
  ) : undefined;

  return (
    <Page
      type="record"
      breadcrumbs={breadcrumbs}
      title={policy.title}
      headingRef={heading}
      primaryAction={(
        <Button label={main.label} variant="primary" isDisabled={disabled || (main.action === "revise" && retired)}
          onClick={(event) => run(main.action, event)} />
      )}
      secondaryActions={items.length > 0 ? <PageHeaderMenu label="More policy actions" items={items} /> : undefined}
      tabs={tabs}
      facts={facts}
      notice={pageNotice}
      overlays={<PolicyFormDrawers access={access} detail={detail} vm={vm} />}
    >
      {tab === "revision" && (
        <ContentStack as="section" aria-label="Current revision">
          <PolicyRevisionView revision={currentRevision} headingLevel={2} showStatus={false} />
          {inForceRevision && inForceRevision.revision !== currentRevision.revision && (
            <PolicyComparison access={access} policyId={policy.id} from={inForceRevision.revision} to={currentRevision.revision}
              onScopeError={vm.rejectScope} />
          )}
        </ContentStack>
      )}
      {tab === "controls" && (
        <PolicyControls access={access} policy={policy} canWrite={!disabled} onAccessChange={onAccessChange} />
      )}
      {tab === "acknowledgements" && (
        <Region title="Acknowledgements" headingId="policy-acknowledgements-heading">
          {lastPublishedRevision ? (
            <PolicyAcknowledgements key={lastPublishedRevision.revision} access={access} revision={lastPublishedRevision} onScopeError={vm.rejectScope} />
          ) : (
            <EmptyState title="No acknowledgements yet" headingLevel={3} isCompact
              description="Acknowledgements open once a revision is approved with an effective date." />
          )}
        </Region>
      )}
      {tab === "history" && (
        <PolicyHistory access={access} policyId={policy.id} latestPublishedRevision={lastPublishedRevision?.revision}
          onAccessError={vm.rejectScope} />
      )}
    </Page>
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
    return <PolicyReviewForm revision={currentRevision} busy={writing} error={error} refusal={vm.refusal} onCancel={vm.cancel} memberId={access.memberId}
      onSave={(review) => vm.submit({ kind: "review", base: currentRevision, review })} />;
  }
  if (action === "publish") {
    return <PolicyPublishConfirmation revision={currentRevision} busy={writing} error={error} onCancel={vm.cancel}
      onPublish={() => vm.submit({ kind: "publish", base: currentRevision })} />;
  }
  return null;
}
