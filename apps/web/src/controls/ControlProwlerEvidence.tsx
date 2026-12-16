import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { evidenceHref } from "../overview-workflow/workflowState";
import { MemberPerson } from "../people/useMemberPeople";
import { prowlerScanRecordHref, workspaceHref } from "../routes/paths";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import {
  Actions,
  ContentStack,
  DividerRows,
  Facts,
  FilterBar,
  FilterSelector,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  PageFailure,
  Region,
  RowWithAction,
  TightStack,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Pager } from "../ui/states";
import { PeekSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";
import {
  changesControl,
  lacksViewCapability,
  reachesSection,
} from "../workspace-session/capabilities";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import ProwlerEvidenceForm from "./ProwlerEvidenceForm";
import type {
  FindingVerificationReceipt,
  ProwlerEffectiveVerdict,
  ProwlerFindingView,
  ProwlerScopeAssessmentView,
  ProwlerScopeItemKind,
} from "./prowlerEvidenceTransport";
import type { Control } from "./transport";
import {
  useControlProwlerEvidence,
  type ProwlerRevisionFilter,
} from "./useControlProwlerEvidence";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

function serializeFilter(filter: ProwlerRevisionFilter): string {
  if (filter === "all") return "all";
  if (filter === "current") return "current";
  return `rev:${filter}`;
}

function parseFilter(value: string): ProwlerRevisionFilter {
  if (value === "all") return "all";
  if (value === "current") return "current";
  const match = /^rev:([1-9][0-9]*)$/.exec(value);
  return match ? Number(match[1]) : "all";
}

function scopeKindLabel(kind: ProwlerScopeItemKind): string {
  switch (kind) {
    case "check":
      return "Check";
    case "region":
      return "Region";
    case "service":
      return "Service";
    case "check_region":
      return "Check & region";
  }
}

function ProwlerVerdictMark({ verdict }: { verdict: ProwlerEffectiveVerdict }) {
  switch (verdict) {
    case "passed":
      return <CheckResultBadge result="passed" />;
    case "failed":
      return <CheckResultBadge result="failed" />;
    case "insufficient_evidence":
      return <CheckResultBadge result="insufficient_evidence" />;
    case "excepted":
      return <LifecycleText kind="prowler_verdict" state="excepted" />;
  }
}

function scopeCountFacts(item: ProwlerScopeAssessmentView): string[] {
  if (item.assessmentState === "not_assessed") {
    return [scopeKindLabel(item.itemKind), "No findings in latest scan"];
  }
  const facts = [
    scopeKindLabel(item.itemKind),
    `${item.findingCount} ${item.findingCount === 1 ? "finding" : "findings"}`,
  ];
  if (item.passedCount > 0) facts.push(`${item.passedCount} passed`);
  if (item.failedCount > 0) facts.push(`${item.failedCount} failed`);
  if (item.mutedCount > 0) facts.push(`${item.mutedCount} muted`);
  if (item.exceptedCount > 0) facts.push(`${item.exceptedCount} excepted`);
  if (item.insufficientEvidenceCount > 0) facts.push(`${item.insufficientEvidenceCount} insufficient`);
  return facts;
}

function downloadVerificationReceipt(receipt: FindingVerificationReceipt, finding: ProwlerFindingView) {
  const blob = new Blob([`${JSON.stringify(receipt, null, 2)}\n`], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `prowler-scan-${finding.scanId}-finding-${finding.id}-receipt.json`;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function ControlProwlerEvidence({
  access,
  control,
  currentRevision,
  canAttach = true,
  needsReload,
  onAccessError,
  onStaleControl,
  onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  currentRevision?: number;
  canAttach?: boolean;
  needsReload: boolean;
  onAccessError: (failure: unknown) => boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlProwlerEvidence({
    access,
    control,
    currentRevision,
    canAttach,
    needsReload,
    onAccessError,
    onStaleControl,
    onReloadControl,
  });

  const attachButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);

  const formOpen = vm.uploadState.kind === "open";
  const isConflict = vm.attachAvailability?.kind === "revision_conflict";

  useLayoutEffect(() => {
    if (hadForm.current && !formOpen) {
      const target = isConflict ? reloadButton.current : attachButton.current;
      if (target) target.focus();
      else document.getElementById("prowler-evidence-heading")?.focus();
    }
    hadForm.current = formOpen;
  }, [formOpen, isConflict]);

  const canReadScans =
    access.role === "operator"
    && access.workspaceId !== "demo"
    && !lacksViewCapability(access, "prowler-scans");
  const canImportScans = canReadScans && reachesSection(access, "manageProwlerImports");
  const canAttachLegacy = !control.retirement && vm.attachAvailability?.kind === "allowed" && changesControl(access, control);

  const legacyBusy =
    vm.listState.kind === "loading"
    || (vm.listState.kind === "ready" && vm.listState.pagingStatus === "loading");
  const findingsBusy =
    vm.findingsState.kind === "loading"
    || (vm.findingsState.kind === "ready" && vm.findingsState.pagingStatus === "loading");

  const nextBefore = vm.listState.kind === "ready" ? vm.listState.page.nextBefore : null;
  const showFindingsPagination =
    vm.findingsState.kind === "ready"
    && (vm.findingsPageNumber > 1 || vm.findingsHasMore);

  const hasHistoricalRevisions = vm.availableRevisions.some(
    (rev) => rev !== vm.effectiveCurrentRevision,
  );
  const showRevisionFilter =
    vm.listState.kind === "ready"
    && vm.listState.page.evidence.length > 0
    && hasHistoricalRevisions
    && control.revision === vm.effectiveCurrentRevision;

  const filterOptions = showRevisionFilter
    ? [
        { value: "all", label: "All retained revisions" },
        {
          value: "current",
          label: `Current revision ${vm.effectiveCurrentRevision}`,
        },
        ...vm.availableRevisions
          .filter((rev) => rev !== vm.effectiveCurrentRevision)
          .map((rev) => ({
            value: `rev:${rev}`,
            label:
              rev < vm.effectiveCurrentRevision
                ? `Revision ${rev} (read-only history)`
                : `Revision ${rev}`,
          })),
      ]
    : [];

  const hasLegacyContent =
    vm.listState.kind === "ready"
    && (vm.listState.page.evidence.length > 0
      || vm.listState.page.configuredAccountId !== null
      || vm.legacyDisabledMidSession
      || vm.attachAvailability?.kind === "revision_conflict");

  const findingsData = vm.findingsState.kind === "ready" ? vm.findingsState.data : undefined;
  const hasFullScanContent = Boolean(
    findingsData
    && (findingsData.findings.length > 0
      || findingsData.scopeAssessments.length > 0
      || findingsData.catalogRuleIds.length > 0),
  );
  const hasSummaryOrScope = Boolean(
    findingsData
    && (findingsData.findings.length > 0
      || findingsData.scopeAssessments.length > 0
      || findingsData.summary.passingCount > 0
      || findingsData.summary.failingCount > 0
      || findingsData.summary.exceptedCount > 0
      || findingsData.summary.insufficientEvidenceCount > 0
      || findingsData.summary.notAssessedCount > 0),
  );
  const hasFindingsError = vm.findingsState.kind === "error" || vm.findingsState.kind === "scope_unavailable";
  const hasLegacyError = vm.listState.kind === "error";
  const hasVisibleProwlerContent =
    hasFullScanContent
    || hasSummaryOrScope
    || vm.includeSuperseded
    || hasLegacyContent
    || hasFindingsError
    || hasLegacyError;
  const scopeKey = `${control.id}:${control.revision}`;
  const [revealedScope, setRevealedScope] = useState<string | null>(null);
  useEffect(() => {
    if (hasVisibleProwlerContent && revealedScope !== scopeKey) {
      setRevealedScope(scopeKey);
    }
  }, [hasVisibleProwlerContent, revealedScope, scopeKey]);
  const isReloadingAfterReveal =
    revealedScope === scopeKey
    && (vm.findingsState.kind === "loading" || vm.listState.kind === "loading");
  if (!hasVisibleProwlerContent && !isReloadingAfterReveal) {
    return null;
  }

  const showFindingsFilter = Boolean(
    findingsData && (findingsData.findings.length > 0 || vm.includeSuperseded),
  );
  const showFullScanEmpty = Boolean(
    findingsData
    && !hasSummaryOrScope
    && !vm.includeSuperseded
    && vm.listState.kind !== "loading"
    && !hasLegacyContent,
  );
  const showScopedEmpty = Boolean(
    findingsData
    && findingsData.findings.length === 0
    && (hasSummaryOrScope || vm.includeSuperseded)
    && !showFullScanEmpty,
  );

  const regionActions = canAttachLegacy || canReadScans ? (
    <>
      {canAttachLegacy && (
        <Button
          ref={attachButton}
          label="Attach Prowler report"
          variant="secondary"
          isDisabled={legacyBusy}
          onClick={vm.openUploadForm}
        />
      )}
      {canReadScans && (
        <Button
          label={canImportScans ? "Import Prowler scan" : "Prowler scans"}
          variant="secondary"
          href={workspaceHref("prowler-scans")}
        />
      )}
    </>
  ) : undefined;

  return (
    <Region
      title="Prowler scanner results"
      mark={{ kind: "scanner", id: "prowler" }}
      level={sectionLevel}
      headingId="prowler-evidence-heading"
      isFocusTarget
      actions={regionActions}
    >
      {(vm.findingsState.kind === "loading" || (vm.listState.kind === "loading" && !hasSummaryOrScope)) && (
        <RegionSkeleton label="Loading Prowler scanner results" rows={2} />
      )}

      {vm.findingsState.kind === "scope_unavailable" && (
        <PageFailure
          kind="denied"
          title="Prowler scanner results unavailable in this scope."
          description={
            vm.findingsState.reason === "unauthorized"
              ? "Operator workspace access is required to read Prowler scanner results."
              : vm.findingsState.reason === "demo_workspace"
                ? "Prowler scanner import is disabled in the demo workspace."
                : "This control or Prowler scanner scope is unavailable in the current workspace."
          }
        />
      )}

      {vm.findingsState.kind === "error" && (
        <PageFailure
          kind="load"
          title={vm.findingsState.message}
          onRetry={() => void vm.loadFindings(null)}
        />
      )}

      {findingsData && (
        <ContentStack>
          {hasSummaryOrScope && (
            <ContentStack>
              <Facts aria-label="Prowler scan summary">
                <MetadataListItem label="Passing">
                  <Text hasTabularNumbers>{findingsData.summary.passingCount}</Text>
                </MetadataListItem>
                <MetadataListItem label="Failing">
                  <Text hasTabularNumbers>{findingsData.summary.failingCount}</Text>
                </MetadataListItem>
                <MetadataListItem label="Excepted">
                  <Text hasTabularNumbers>{findingsData.summary.exceptedCount}</Text>
                </MetadataListItem>
                <MetadataListItem label="Insufficient evidence">
                  <Text hasTabularNumbers>{findingsData.summary.insufficientEvidenceCount}</Text>
                </MetadataListItem>
                <MetadataListItem label="Not assessed">
                  <Text hasTabularNumbers>{findingsData.summary.notAssessedCount}</Text>
                </MetadataListItem>
              </Facts>
              {findingsData.summary.notAssessedCount > 0 && (
                <Text as="p" color="secondary">
                  Unscanned expected scope is recorded as not assessed and never adds passing evidence to this control.
                </Text>
              )}
            </ContentStack>
          )}

          {findingsData.scopeAssessments.length > 0 && (
            <ContentStack>
              <Heading level={3} accessibilityLevel={subsectionLevel}>Expected scope</Heading>
              <DividerRows aria-label="Expected Prowler scope">
                {findingsData.scopeAssessments.map((item) => (
                  <ItemLines
                    key={`${item.itemKind}:${item.itemKey}`}
                    lead={(
                      <InlineRow>
                        <MachineText>
                          <bdi>
                            <BreakAtSeparators value={item.itemKey} />
                          </bdi>
                        </MachineText>
                        {item.assessmentState === "not_assessed" ? (
                          <CoverageText coverage="not_assessed" />
                        ) : item.effectiveVerdict ? (
                          <ProwlerVerdictMark verdict={item.effectiveVerdict} />
                        ) : null}
                      </InlineRow>
                    )}
                    supporting={<InlineFacts items={scopeCountFacts(item)} />}
                  />
                ))}
              </DividerRows>
            </ContentStack>
          )}

          {(hasSummaryOrScope || showFindingsFilter || showScopedEmpty) && (
            <ContentStack aria-busy={findingsBusy || undefined}>
              <Heading level={3} accessibilityLevel={subsectionLevel}>Findings</Heading>

              {showFindingsFilter && (
                <FilterBar
                  count={
                    findingsData.findings.length > 0
                      ? [
                          `${findingsData.findings.length} ${findingsData.findings.length === 1 ? "finding" : "findings"}`,
                          vm.findingsPageNumber > 1 ? `page ${vm.findingsPageNumber}` : undefined,
                        ]
                          .filter(Boolean)
                          .join(" · ")
                      : undefined
                  }
                >
                  <FilterSelector
                    label="Finding history"
                    options={[
                      { value: "current", label: "Current findings" },
                      { value: "all", label: "Include superseded scans" },
                    ]}
                    value={vm.includeSuperseded ? "all" : "current"}
                    defaultValue="current"
                    onChange={(value) => vm.changeIncludeSuperseded(value === "all")}
                    isDisabled={findingsBusy}
                  />
                </FilterBar>
              )}

              {vm.findingsState.kind === "ready" && vm.findingsState.pagingStatus === "error" && (
                <PageFailure
                  kind="load"
                  title="Could not load Prowler scan findings."
                  onRetry={vm.retryFindingsPage}
                />
              )}

              {findingsData.findings.length > 0 && (
                <DividerRows aria-label="Prowler scan findings">
                  {findingsData.findings.map((finding) => {
                    const captionId = `prowler-finding-${finding.id}`;
                    return (
                      <RowWithAction
                        key={finding.id}
                        summary={(
                          <ItemLines
                            lead={(
                              <InlineRow>
                                <Text id={captionId} weight="semibold">
                                  <bdi>{finding.checkTitle}</bdi>
                                </Text>
                                <ProwlerVerdictMark verdict={finding.effectiveVerdict} />
                                {finding.superseded && <LifecycleText kind="record" state="superseded" />}
                              </InlineRow>
                            )}
                            supporting={(
                              <InlineFacts
                                items={[
                                  <MachineText type="supporting">
                                    <bdi>
                                      <BreakAtSeparators value={finding.prowlerCheckId} />
                                    </bdi>
                                  </MachineText>,
                                  <>Observed <DateText value={finding.observedAt} withTime /></>,
                                  <Link href={prowlerScanRecordHref(finding.scanId)} color="inherit">
                                    Scan #{finding.scanId}
                                  </Link>,
                                ]}
                              />
                            )}
                            body={(
                              <InlineFacts
                                items={[
                                  <MachineText type="supporting" color="secondary">
                                    <bdi>
                                      <BreakAtSeparators value={finding.resourceId} />
                                    </bdi>
                                  </MachineText>,
                                  finding.scannerSuppressed ? "Muted in scanner" : undefined,
                                ]}
                              />
                            )}
                          />
                        )}
                        action={(
                          <Button
                            label="Inspect receipt"
                            aria-describedby={captionId}
                            variant="ghost"
                            onClick={() => void vm.openVerification(finding)}
                          />
                        )}
                      />
                    );
                  })}
                </DividerRows>
              )}

              {showScopedEmpty && (
                <EmptyState
                  isCompact
                  headingLevel={subsectionLevel}
                  title={
                    vm.includeSuperseded
                      ? "No Prowler scan findings have been recorded for this control yet."
                      : "No current Prowler scan findings are recorded for this control."
                  }
                  description={
                    canImportScans
                      ? "Import a Prowler AWS scan to record findings for this control."
                      : "Findings appear here after an administrator or program manager imports a Prowler AWS scan."
                  }
                />
              )}

              {showFindingsPagination && (
                <Pager
                  label="Prowler scan findings pagination"
                  page={vm.findingsPageNumber}
                  pageSize={REGISTER_PAGE_SIZE}
                  itemCount={findingsData.findings.length}
                  hasMore={vm.findingsHasMore}
                  isDisabled={findingsBusy}
                  onChange={vm.goToFindingsPage}
                />
              )}
            </ContentStack>
          )}

          {showFullScanEmpty && (
            <EmptyState
              isCompact
              headingLevel={subsectionLevel}
              title="No Prowler scan findings have been imported for this control yet."
              description={
                canImportScans
                  ? "Import a Prowler AWS scan to record findings and expected-scope coverage for this control."
                  : "Prowler scan findings matching this control will appear here once imported."
              }
            />
          )}
        </ContentStack>
      )}

      {vm.listState.kind === "error" && vm.findingsState.kind !== "error" && (
        <PageFailure
          kind="load"
          title={vm.listState.message}
          onRetry={() => void vm.load(null)}
        />
      )}

      {hasLegacyContent && vm.listState.kind === "ready" && (
        <ContentStack>
          {hasSummaryOrScope && <Divider />}
          {hasSummaryOrScope && (
            <Heading level={3} accessibilityLevel={subsectionLevel}>Single-check Prowler attachments</Heading>
          )}

          {vm.attachAvailability?.kind === "revision_conflict" && (
            <Banner
              status="warning"
              role="alert"
              title="The control revision changed"
              description={
                vm.reloadError
                || (vm.attachAvailability.latestObservedRevision
                  ? `Retained scanner results already reference control revision ${vm.attachAvailability.latestObservedRevision}. Reload the current control revision before attaching a new report.`
                  : "Reload the current control revision, then select the Prowler report file again. Pending uploads are never retargeted to a different revision automatically.")
              }
              endContent={
                <Button
                  ref={reloadButton}
                  label="Reload control revision"
                  variant="secondary"
                  isLoading={vm.reloading}
                  isDisabled={legacyBusy}
                  onClick={() => void vm.reloadControl()}
                />
              }
            />
          )}

          {vm.attachAvailability?.kind === "disabled_scope"
            && (vm.listState.page.evidence.length > 0 || vm.legacyDisabledMidSession) && (
            <NotSetUp
              capability="Prowler report import"
              consequence="Single-check Prowler reports cannot be attached to this control yet. Results already kept stay readable below."
              access={access}
              headingLevel={3}
              inSetupCheck={false}
            />
          )}

          {vm.attachAvailability?.kind === "read_only_history" && (
            <Banner
              status="info"
              collapsible={false}
              isDismissable={!vm.attachAvailability.canReturnToCurrent}
              role="status"
              title="Read-only scanner history"
              description={
                vm.attachAvailability.reason === "older_revision"
                  ? `Viewing retained scanner results for earlier control revision ${vm.attachAvailability.viewingRevision}. New Prowler reports can only be attached to current revision ${vm.attachAvailability.currentRevision}.`
                  : "You have read-only access to retained scanner history and cannot attach new Prowler reports."
              }
              endContent={
                vm.attachAvailability.canReturnToCurrent ? (
                  <Button
                    label="Return to current revision"
                    variant="secondary"
                    onClick={() => vm.changeRevisionFilter("current")}
                  />
                ) : undefined
              }
            />
          )}

          {!control.retirement && vm.attachAvailability?.kind === "allowed" && (
            <Text as="p" color="secondary">
              Configured import scope: AWS account{" "}
              <Code size="inherit">{vm.attachAvailability.configuredAccountId}</Code> · Attaching to
              current control revision {control.revision}
            </Text>
          )}

          {!control.retirement && vm.uploadState.kind === "open" && vm.attachAvailability?.kind === "allowed" && (
            <ProwlerEvidenceForm
              revision={control.revision}
              configuredAccountId={vm.attachAvailability.configuredAccountId}
              file={vm.uploadState.file}
              prepared={vm.uploadState.prepared}
              readingFile={vm.uploadState.readingFile}
              fileError={vm.uploadState.fileError}
              coverage={vm.uploadState.coverage}
              submitting={vm.uploadState.submitting}
              submitError={vm.uploadState.submitError}
              onSelectFile={vm.selectFile}
              onSelectCoverage={vm.selectCoverage}
              onSubmit={() => void vm.submitUpload()}
              onCancel={vm.closeUploadForm}
            />
          )}

          {showRevisionFilter && (
            <FilterBar>
              <FilterSelector
                label="Filter retained revisions"
                options={filterOptions}
                value={serializeFilter(vm.revisionFilter)}
                defaultValue="all"
                onChange={(value) => vm.changeRevisionFilter(parseFilter(value))}
                isDisabled={legacyBusy || (vm.uploadState.kind === "open" && vm.uploadState.submitting)}
              />
            </FilterBar>
          )}

          {vm.visibleEvidence.length > 0 ? (
            <DividerRows aria-label="Retained Prowler scanner results">
              {vm.visibleEvidence.map((item) => {
                const revisionTag =
                  item.controlRevision === vm.effectiveCurrentRevision
                    ? "current revision"
                    : item.controlRevision < vm.effectiveCurrentRevision
                      ? "earlier revision"
                      : "newer revision";
                return (
                  <TightStack key={item.id}>
                    <InlineRow>
                      <Text weight="semibold">
                        Prowler {item.scannerVersion} · <BreakAtSeparators value={item.checkId} />
                      </Text>
                      <ScannerVerdictText verdict={item.reportedVerdict} />
                      <ScannerCoverageText coverage={item.reportedCoverage} />
                      <ImportFreshnessText freshness={item.freshnessAtImport} />
                    </InlineRow>
                    <InlineRow>
                      <MemberPerson person={item.submittedBy} secondary="Submitted by" inline />
                      <InlineFacts
                        items={[
                          `Control revision ${item.controlRevision} (${revisionTag})`,
                          <>Observed <DateText value={item.observedAt} withTime /></>,
                          <>Submitted <DateText value={item.recordedAt} withTime /></>,
                        ]}
                      />
                    </InlineRow>
                    <InlineRow>
                      <Text type="supporting">
                        AWS account <Code size="inherit">{item.accountId}</Code>
                      </Text>
                      <Text type="supporting">
                        Resource{" "}
                        <Code size="inherit">
                          <BreakAtSeparators value={item.resourceId} />
                        </Code>
                      </Text>
                      <InlineRow>
                        <Text type="supporting">Source fingerprint</Text>
                        <Identifier value={item.sourceDigest} label="source fingerprint" />
                      </InlineRow>
                    </InlineRow>
                  </TightStack>
                );
              })}
            </DividerRows>
          ) : vm.listState.page.configuredAccountId !== null ? (
            <EmptyState
              isCompact
              headingLevel={subsectionLevel}
              title={
                vm.revisionFilter === "all"
                  ? "No Prowler scanner results have been attached to this control yet."
                  : vm.revisionFilter === "current"
                    ? `No Prowler scanner results have been attached to current revision ${vm.effectiveCurrentRevision} yet.`
                    : `No Prowler scanner results recorded for control revision ${vm.revisionFilter}.`
              }
              description={
                vm.attachAvailability?.kind === "allowed"
                  ? "Attach a Prowler JSON-OCSF report file to keep scanner findings with this revision."
                  : vm.attachAvailability?.kind === "revision_conflict"
                    ? "Reload the current control revision before attaching a Prowler report."
                    : vm.attachAvailability?.kind === "read_only_history"
                      && vm.attachAvailability.reason === "older_revision"
                      ? "Switch to the current control revision to attach a Prowler report."
                      : "An operator can attach a Prowler JSON-OCSF report file to this control."
              }
            />
          ) : null}

          {vm.listState.pagingStatus === "error" && (
            <PageFailure
              kind="load"
              title="Could not load older Prowler scanner results."
              action={(
                <Button
                  label="Retry"
                  variant="secondary"
                  isDisabled={formOpen}
                  onClick={() => void vm.load(nextBefore)}
                />
              )}
            />
          )}

          {nextBefore && vm.listState.pagingStatus !== "error" && (
            <Actions>
              <Button
                label="Load older Prowler results"
                variant="secondary"
                isLoading={vm.listState.pagingStatus === "loading"}
                isDisabled={formOpen || vm.reloading}
                onClick={() => void vm.load(nextBefore)}
              />
            </Actions>
          )}
        </ContentStack>
      )}

      <OverlayPresence value={vm.verificationState.kind !== "closed" ? vm.verificationState : null}>
        {(verification) => (
          <InfoDrawer
            isOpen
            wholeTimes
            title={verification.finding.checkTitle}
            subtitle={`Scan #${verification.finding.scanId} · Finding #${verification.finding.findingIndex}`}
            onClose={vm.closeVerification}
            footer={verification.kind === "ready" ? (
              <>
                <TextLink href={prowlerScanRecordHref(verification.finding.scanId)}>
                  Open scan #{verification.finding.scanId}
                </TextLink>
                <Button
                  label="Download receipt"
                  variant="secondary"
                  onClick={() => {
                    if (verification.kind === "ready") {
                      downloadVerificationReceipt(verification.receipt, verification.finding);
                    }
                  }}
                />
              </>
            ) : undefined}
          >
            {verification.kind === "loading" && (
              <PeekSkeleton label="Loading offline verification receipt" />
            )}

            {verification.kind === "error" && (
              <PageFailure
                kind="load"
                title={verification.message}
                onRetry={verification.retryable ? () => {
                  if (verification.kind === "error") {
                    void vm.openVerification(verification.finding);
                  }
                } : undefined}
              />
            )}

            {verification.kind === "ready" && (
              <>
                <PeekBlock title="Finding status">
                  <ContentStack>
                    <InlineRow>
                      <ProwlerVerdictMark verdict={verification.finding.effectiveVerdict} />
                      {verification.finding.superseded && (
                        <LifecycleText kind="record" state="superseded" />
                      )}
                      <Text type="supporting" color="secondary">
                        Raw status: {verification.receipt.finding.rawStatusCode}
                      </Text>
                    </InlineRow>
                    {verification.finding.scannerSuppressed && (
                      <Text color="secondary">
                        {verification.finding.suppressionNote
                          ?? `Muted in scanner (${verification.finding.rawStatusCode}).`}
                      </Text>
                    )}
                    {verification.finding.superseded && verification.finding.supersededByScanId && (
                      <Text color="secondary">
                        Superseded by{" "}
                        <TextLink
                          href={prowlerScanRecordHref(verification.finding.supersededByScanId)}
                        >
                          Scan #{verification.finding.supersededByScanId}
                        </TextLink>
                        .
                      </Text>
                    )}
                    <ActionLink href={evidenceHref(verification.finding.checkId)} label="Open recorded check in Evidence" />
                  </ContentStack>
                </PeekBlock>

                <PeekBlock title="Receipt summary">
                  <Facts placement="peek">
                    <MetadataListItem label="Format">
                      <MachineText>{verification.receipt.format}</MachineText>
                    </MetadataListItem>
                    <MetadataListItem label="Scanner">
                      <Text>
                        Prowler {verification.receipt.finding.scannerVersion} · OCSF{" "}
                        {verification.receipt.finding.ocsfSchemaVersion}
                      </Text>
                    </MetadataListItem>
                    <MetadataListItem label="AWS account">
                      <MachineText><bdi>{verification.receipt.finding.accountId}</bdi></MachineText>
                    </MetadataListItem>
                    <MetadataListItem label="Reported">
                      <ProwlerVerdictMark
                        verdict={
                          verification.receipt.finding.reportedVerdict === "pass"
                            ? "passed"
                            : verification.receipt.finding.reportedVerdict === "fail"
                              ? "failed"
                              : "insufficient_evidence"
                        }
                      />
                    </MetadataListItem>
                    <MetadataListItem label="Observed">
                      <DateText value={verification.receipt.finding.observedAt} withTime />
                    </MetadataListItem>
                  </Facts>
                </PeekBlock>

                <PeekBlock title="Attested finding">
                  <Facts placement="peek">
                    <MetadataListItem label="Prowler check">
                      <MachineText>
                        <bdi>
                          <BreakAtSeparators value={verification.receipt.finding.prowlerCheckId} />
                        </bdi>
                      </MachineText>
                    </MetadataListItem>
                    <MetadataListItem label="Region & service">
                      <Text>{verification.receipt.finding.region} · {verification.receipt.finding.service}</Text>
                    </MetadataListItem>
                    <MetadataListItem label="Resource">
                      <MachineText>
                        <bdi>
                          <BreakAtSeparators value={verification.receipt.finding.resourceId} />
                        </bdi>
                      </MachineText>
                    </MetadataListItem>
                    <MetadataListItem label="Source">
                      <Identifier
                        value={verification.receipt.finding.sourceDigest}
                        label="source fingerprint"
                      />
                    </MetadataListItem>
                    <MetadataListItem label="Check">
                      <Identifier
                        value={verification.receipt.finding.checkId}
                        label="check fingerprint"
                      />
                    </MetadataListItem>
                  </Facts>
                </PeekBlock>

                <PeekBlock title="Offline verification">
                  <Text as="p" color="secondary">
                    Download this receipt and the stored report from Scan #
                    {verification.finding.scanId}, then run{" "}
                    <Code size="inherit">verify-prowler-evidence</Code> offline without database or
                    network access.
                  </Text>
                </PeekBlock>
              </>
            )}
          </InfoDrawer>
        )}
      </OverlayPresence>
    </Region>
  );
}
