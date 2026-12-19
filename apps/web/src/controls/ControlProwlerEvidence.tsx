import { FileSearch } from "lucide-react";
import { RowActionButton } from "../ui/RowAction";
import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { formatCount } from "../ui/format";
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
  FilterFooter,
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
import { saveBlob } from "../shared/download";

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
      return translate("check");
    case "region":
      return translate("region");
    case "service":
      return translate("service");
    case "check_region":
      return translate("checkRegion");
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
    return [scopeKindLabel(item.itemKind), translate("noFindingsInLatestScan")];
  }
  const facts = [
    scopeKindLabel(item.itemKind),
    translate("findingCount", { count: item.findingCount, value: formatCount(item.findingCount) }),
  ];
  if (item.passedCount > 0) facts.push(translate("recordPassed", { value: formatCount(item.passedCount) }));
  if (item.failedCount > 0) facts.push(translate("recordFailed", { value: formatCount(item.failedCount) }));
  if (item.mutedCount > 0) facts.push(translate("recordMuted", { value: formatCount(item.mutedCount) }));
  if (item.exceptedCount > 0) facts.push(translate("recordExcepted", { value: formatCount(item.exceptedCount) }));
  if (item.insufficientEvidenceCount > 0) facts.push(translate("recordInsufficient", { value: formatCount(item.insufficientEvidenceCount) }));
  return facts;
}

function downloadVerificationReceipt(receipt: FindingVerificationReceipt, finding: ProwlerFindingView) {
  const blob = new Blob([`${JSON.stringify(receipt, null, 2)}\n`], { type: "application/json" });
  saveBlob(blob, `prowler-scan-${finding.scanId}-finding-${finding.id}-receipt.json`);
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
  const { t } = useTranslation("controls-frameworks");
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
        { value: "all", label: t("allRetainedRevisions") },
        {
          value: "current",
          label: t("currentRevision1", { value: vm.effectiveCurrentRevision }),
        },
        ...vm.availableRevisions
          .filter((rev) => rev !== vm.effectiveCurrentRevision)
          .map((rev) => ({
            value: `rev:${rev}`,
            label:
              rev < vm.effectiveCurrentRevision
                ? t("revision1ReadOnlyHistory", { value: rev })
                : t("revisionNumber", { value: rev }),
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
          label={t("attachProwlerReport")}
          variant="secondary"
          isDisabled={legacyBusy}
          onClick={vm.openUploadForm}
        />
      )}
      {canReadScans && (
        <Button
          label={canImportScans ? t("importProwlerScan") : t("prowlerScans")}
          variant="secondary"
          href={workspaceHref("prowler-scans")}
        />
      )}
    </>
  ) : undefined;

  return (
    <Region
      title={t("prowlerScannerResults")}
      mark={{ kind: "scanner", id: "prowler" }}
      level={sectionLevel}
      headingId="prowler-evidence-heading"
      isFocusTarget
      actions={regionActions}
    >
      {(vm.findingsState.kind === "loading" || (vm.listState.kind === "loading" && !hasSummaryOrScope)) && (
        <RegionSkeleton label={t("loadingProwlerScannerResults")} rows={2} />
      )}

      {vm.findingsState.kind === "scope_unavailable" && (
        <PageFailure
          kind="denied"
          title={t("prowlerScannerResultsUnavailableInThisScope")}
          description={
            vm.findingsState.reason === "unauthorized"
              ? t("operatorWorkspaceAccessIsRequiredToReadProwler")
              : vm.findingsState.reason === "demo_workspace"
                ? t("prowlerScannerImportIsDisabledInTheDemo")
                : t("thisControlOrProwlerScannerScopeIsUnavailable")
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
              <Facts aria-label={t("prowlerScanSummary")}>
                <MetadataListItem label={t("passing")}>
                  <Text hasTabularNumbers>{findingsData.summary.passingCount}</Text>
                </MetadataListItem>
                <MetadataListItem label={t("failing")}>
                  <Text hasTabularNumbers>{findingsData.summary.failingCount}</Text>
                </MetadataListItem>
                <MetadataListItem label={t("excepted")}>
                  <Text hasTabularNumbers>{findingsData.summary.exceptedCount}</Text>
                </MetadataListItem>
                <MetadataListItem label={t("insufficientEvidence")}>
                  <Text hasTabularNumbers>{findingsData.summary.insufficientEvidenceCount}</Text>
                </MetadataListItem>
                <MetadataListItem label={t("notAssessed")}>
                  <Text hasTabularNumbers>{findingsData.summary.notAssessedCount}</Text>
                </MetadataListItem>
              </Facts>
              {findingsData.summary.notAssessedCount > 0 && (
                <Text as="p" color="secondary">
                  {t("unscannedExpectedScopeIsRecordedAsNotAssessed")}
                </Text>
              )}
            </ContentStack>
          )}

          {findingsData.scopeAssessments.length > 0 && (
            <ContentStack>
              <Heading level={3} accessibilityLevel={subsectionLevel}>{t("expectedScope")}</Heading>
              <DividerRows aria-label={t("expectedProwlerScope")}>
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
              <Heading level={3} accessibilityLevel={subsectionLevel}>{t("findings")}</Heading>

              {showFindingsFilter && (
                <FilterBar
                  count={
                    findingsData.findings.length > 0
                      ? [
                          t("findingCount", { count: findingsData.findings.length, value: formatCount(findingsData.findings.length) }),
                          vm.findingsPageNumber > 1 ? t("page1", { value: vm.findingsPageNumber }) : undefined,
                        ]
                          .filter(Boolean)
                          .join(" · ")
                      : undefined
                  }
                >
                  <FilterSelector
                    label={t("findingHistory")}
                    options={[
                      { value: "current", label: t("currentFindings") },
                      { value: "all", label: t("includeSupersededScans") },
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
                  title={t("couldNotLoadProwlerScanFindings")}
                  onRetry={vm.retryFindingsPage}
                />
              )}

              {findingsData.findings.length > 0 && (
                <DividerRows aria-label={t("prowlerScanFindings")}>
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
                                  <>{t("observed")} <DateText value={finding.observedAt} withTime /></>,
                                  <Link href={prowlerScanRecordHref(finding.scanId)} color="inherit">
                                    {t("scan")}{finding.scanId}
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
                                  finding.scannerSuppressed ? t("mutedInScanner") : undefined,
                                ]}
                              />
                            )}
                          />
                        )}
                        action={(
                          <RowActionButton
                            rowIcon={FileSearch}
                            label={t("inspectReceipt")}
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
                      ? t("noProwlerScanFindingsHaveBeenRecordedFor")
                      : t("noCurrentProwlerScanFindingsAreRecordedFor")
                  }
                  description={
                    canImportScans
                      ? t("importAProwlerAWSScanToRecordFindings")
                      : t("findingsAppearHereAfterAnAdministratorOrProgram")
                  }
                />
              )}

              {showFindingsPagination && (
                <Pager
                  label={t("prowlerScanFindingsPagination")}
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
              title={t("noProwlerScanFindingsHaveBeenImportedFor")}
              description={
                canImportScans
                  ? t("importAProwlerAWSScanToRecordFindingsText")
                  : t("prowlerScanFindingsMatchingThisControlWillAppear")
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
            <Heading level={3} accessibilityLevel={subsectionLevel}>{t("singleCheckProwlerAttachments")}</Heading>
          )}

          {vm.attachAvailability?.kind === "revision_conflict" && (
            <Banner
              status="warning"
              role="alert"
              title={t("theControlRevisionChanged")}
              description={
                vm.reloadError
                || (vm.attachAvailability.latestObservedRevision
                  ? t("retainedScannerResultsAlreadyReferenceControlRevision1", { value: vm.attachAvailability.latestObservedRevision })
                  : t("reloadTheCurrentControlRevisionThenSelectThe"))
              }
              endContent={
                <Button
                  ref={reloadButton}
                  label={t("reloadControlRevision")}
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
              capability={t("prowlerReportImport")}
              consequence={t("singleCheckProwlerReportsCannotBeAttachedTo")}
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
              title={t("readOnlyScannerHistory")}
              description={
                vm.attachAvailability.reason === "older_revision"
                  ? t("viewingRetainedScannerResultsForEarlierControlRevision", { value: vm.attachAvailability.viewingRevision, second: vm.attachAvailability.currentRevision })
                  : t("youHaveReadOnlyAccessToRetainedScanner")
              }
              endContent={
                vm.attachAvailability.canReturnToCurrent ? (
                  <Button
                    label={t("returnToCurrentRevision")}
                    variant="secondary"
                    onClick={() => vm.changeRevisionFilter("current")}
                  />
                ) : undefined
              }
            />
          )}

          {!control.retirement && vm.attachAvailability?.kind === "allowed" && (
            <Text as="p" color="secondary">
              {t("configuredImportScopeAWSAccount")}{" "}
              <Code size="inherit">{vm.attachAvailability.configuredAccountId}</Code> {t("attachingToCurrentControlRevision")} {control.revision}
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
                label={t("filterRetainedRevisions")}
                options={filterOptions}
                value={serializeFilter(vm.revisionFilter)}
                defaultValue="all"
                onChange={(value) => vm.changeRevisionFilter(parseFilter(value))}
                isDisabled={legacyBusy || (vm.uploadState.kind === "open" && vm.uploadState.submitting)}
              />
            </FilterBar>
          )}

          {vm.visibleEvidence.length > 0 ? (
            <DividerRows aria-label={t("retainedProwlerScannerResults")}>
              {vm.visibleEvidence.map((item) => {
                const revisionTag =
                  item.controlRevision === vm.effectiveCurrentRevision
                    ? t("currentRevision")
                    : item.controlRevision < vm.effectiveCurrentRevision
                      ? t("earlierRevision")
                      : t("newerRevision");
                return (
                  <TightStack key={item.id}>
                    <InlineRow>
                      <Text weight="semibold">
                        {t("prowler")} {item.scannerVersion} · <BreakAtSeparators value={item.checkId} />
                      </Text>
                      <ScannerVerdictText verdict={item.reportedVerdict} />
                      <ScannerCoverageText coverage={item.reportedCoverage} />
                      <ImportFreshnessText freshness={item.freshnessAtImport} />
                    </InlineRow>
                    <InlineRow>
                      <MemberPerson person={item.submittedBy} secondary={t("submittedBy")} inline />
                      <InlineFacts
                        items={[
                          t("controlRevision12", { value: item.controlRevision, second: revisionTag }),
                          <>{t("observed")} <DateText value={item.observedAt} withTime /></>,
                          <>{t("submitted")} <DateText value={item.recordedAt} withTime /></>,
                        ]}
                      />
                    </InlineRow>
                    <InlineRow>
                      <Text type="supporting">
                        {t("awsAccount")} <Code size="inherit">{item.accountId}</Code>
                      </Text>
                      <Text type="supporting">
                        {t("resource")}{" "}
                        <Code size="inherit">
                          <BreakAtSeparators value={item.resourceId} />
                        </Code>
                      </Text>
                      <InlineRow>
                        <Text type="supporting">{t("sourceFingerprint")}</Text>
                        <Identifier value={item.sourceDigest} label={t("sourceFingerprintText")} />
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
                  ? t("noProwlerScannerResultsHaveBeenAttachedTo")
                  : vm.revisionFilter === "current"
                    ? t("noProwlerScannerResultsHaveBeenAttachedToText", { value: vm.effectiveCurrentRevision })
                    : t("noProwlerScannerResultsRecordedForControlRevision", { value: vm.revisionFilter })
              }
              description={
                vm.attachAvailability?.kind === "allowed"
                  ? t("attachAProwlerJSONOCSFReportFileTo")
                  : vm.attachAvailability?.kind === "revision_conflict"
                    ? t("reloadTheCurrentControlRevisionBeforeAttachingA")
                    : vm.attachAvailability?.kind === "read_only_history"
                      && vm.attachAvailability.reason === "older_revision"
                      ? t("switchToTheCurrentControlRevisionToAttach")
                      : t("anOperatorCanAttachAProwlerJSONOCSF")
              }
            />
          ) : null}

          {showRevisionFilter && nextBefore === null && !legacyBusy && !formOpen && (
            <FilterFooter total={vm.listState.page.evidence.length} matching={vm.visibleEvidence.length}
              onClear={() => vm.changeRevisionFilter("all")} />
          )}

          {vm.listState.pagingStatus === "error" && (
            <PageFailure
              kind="load"
              title={t("couldNotLoadOlderProwlerScannerResults")}
              action={(
                <Button
                  label={t("retry")}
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
                label={t("loadOlderProwlerResults")}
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
            subtitle={t("scan1Finding2", { value: verification.finding.scanId, second: verification.finding.findingIndex })}
            onClose={vm.closeVerification}
            footer={verification.kind === "ready" ? (
              <>
                <ActionLink href={prowlerScanRecordHref(verification.finding.scanId)} label={t("openScan1", { value: verification.finding.scanId })} />
                <Button
                  label={t("downloadReceipt")}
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
              <PeekSkeleton label={t("loadingOfflineVerificationReceipt")} />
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
                <PeekBlock title={t("findingStatus")}>
                  <ContentStack>
                    <InlineRow>
                      <ProwlerVerdictMark verdict={verification.finding.effectiveVerdict} />
                      {verification.finding.superseded && (
                        <LifecycleText kind="record" state="superseded" />
                      )}
                      <Text type="supporting" color="secondary">
                        {t("rawStatus")} {verification.receipt.finding.rawStatusCode}
                      </Text>
                    </InlineRow>
                    {verification.finding.scannerSuppressed && (
                      <Text color="secondary">
                        {verification.finding.suppressionNote
                          ?? t("mutedInScanner1", { value: verification.finding.rawStatusCode })}
                      </Text>
                    )}
                    {verification.finding.superseded && verification.finding.supersededByScanId && (
                      <Text color="secondary">
                        {t("supersededBy")}{" "}
                        <TextLink
                          href={prowlerScanRecordHref(verification.finding.supersededByScanId)}
                        >
                          {t("scan")}{verification.finding.supersededByScanId}
                        </TextLink>
                        .
                      </Text>
                    )}
                    <ActionLink isFlush href={evidenceHref(verification.finding.checkId)} label={t("openRecordedCheckInEvidence")} />
                  </ContentStack>
                </PeekBlock>

                <PeekBlock title={t("receiptSummary")}>
                  <Facts placement="peek">
                    <MetadataListItem label={t("format")}>
                      <MachineText>{verification.receipt.format}</MachineText>
                    </MetadataListItem>
                    <MetadataListItem label={t("scanner")}>
                      <Text>
                        {t("prowler")} {verification.receipt.finding.scannerVersion} {t("ocsf")}{" "}
                        {verification.receipt.finding.ocsfSchemaVersion}
                      </Text>
                    </MetadataListItem>
                    <MetadataListItem label={t("awsAccount")}>
                      <MachineText><bdi>{verification.receipt.finding.accountId}</bdi></MachineText>
                    </MetadataListItem>
                    <MetadataListItem label={t("reported")}>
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
                    <MetadataListItem label={t("observed")}>
                      <DateText value={verification.receipt.finding.observedAt} withTime />
                    </MetadataListItem>
                  </Facts>
                </PeekBlock>

                <PeekBlock title={t("attestedFinding")}>
                  <Facts placement="peek">
                    <MetadataListItem label={t("prowlerCheck")}>
                      <MachineText>
                        <bdi>
                          <BreakAtSeparators value={verification.receipt.finding.prowlerCheckId} />
                        </bdi>
                      </MachineText>
                    </MetadataListItem>
                    <MetadataListItem label={t("regionService")}>
                      <Text>{verification.receipt.finding.region} · {verification.receipt.finding.service}</Text>
                    </MetadataListItem>
                    <MetadataListItem label={t("resource")}>
                      <MachineText>
                        <bdi>
                          <BreakAtSeparators value={verification.receipt.finding.resourceId} />
                        </bdi>
                      </MachineText>
                    </MetadataListItem>
                    <MetadataListItem label={t("source")}>
                      <Identifier
                        value={verification.receipt.finding.sourceDigest}
                        label={t("sourceFingerprintText")}
                      />
                    </MetadataListItem>
                    <MetadataListItem label={t("check")}>
                      <Identifier
                        value={verification.receipt.finding.checkId}
                        label={t("checkFingerprint")}
                      />
                    </MetadataListItem>
                  </Facts>
                </PeekBlock>

                <PeekBlock title={t("offlineVerification")}>
                  <Text as="p" color="secondary">
                    {t("downloadThisReceiptAndTheStoredReportFrom")}
                    {verification.finding.scanId}{t("thenRun")}{" "}
                    <Code size="inherit">{t("verifyProwlerEvidence")}</Code> {t("offlineWithoutDatabaseOrNetworkAccess")}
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
