import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type {
  ProwlerEffectiveVerdict,
  ProwlerEvidence,
  ProwlerFindingView,
} from "../controls/prowlerEvidenceTransport";
import { CheckTimestamp } from "../WorkspaceOverview";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useActionToast } from "../ui/feedback";
import {
  Actions,
  ContentStack,
  DividerRows,
  InlineFacts,
  InlineRow,
  MachineText,
  TightStack,
} from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { PeriodAnswerText, PeriodCheckFailure, reviewBlockedReason } from "./EngagementStates";
import { prowlerRecordKey } from "./helpers";
import ProwlerEvidenceMetadata, { ProwlerFindingMetadata } from "./ProwlerEvidenceMetadata";
import type { AuditSelection, PeriodRecord, PinnedProwlerCandidate, RecordPeriod } from "./types";
import { usePeriodPreview } from "./usePeriodPreview";
import { useProwlerEvidenceCandidates } from "./useProwlerEvidenceCandidates";

type PickerProps = {
  access: WorkspaceAccess;
  periodFrom: string;
  periodUntil: string;
  selected: readonly PinnedProwlerCandidate[];
  selections?: readonly AuditSelection[];
  atLimit: boolean;
  disabled: boolean;
  onPin: (item: PinnedProwlerCandidate) => void;
  onRemove: (item: PinnedProwlerCandidate) => void;
  onPinCheck?: (selection: AuditSelection, label?: string) => void;
  onRemoveCheck?: (selection: AuditSelection) => void;
  onAuthFailure: (failure?: ApiError) => void;
};

type BrowseMode = "controls" | "scans";

function periodRecord(controlId: string, item: ProwlerEvidence): PeriodRecord {
  return {
    kind: "prowler",
    controlId,
    controlRevision: item.controlRevision,
    prowlerEvidenceId: item.id,
  };
}

function findingPeriodRecord(finding: ProwlerFindingView): PeriodRecord {
  return {
    kind: "check",
    checkId: finding.checkId,
  };
}

type InspectedCandidate =
  | {
      kind: "legacy";
      controlId: string;
      controlTitle: string;
      evidence: ProwlerEvidence;
    }
  | {
      kind: "finding";
      controlId?: string;
      controlTitle?: string;
      finding: ProwlerFindingView;
    };

function FindingVerdictMark({ verdict }: { verdict: ProwlerEffectiveVerdict }) {
  switch (verdict) {
    case "passed":
      return <CheckResultBadge result="passed" />;
    case "failed":
      return <CheckResultBadge result="failed" />;
    case "insufficient_evidence":
      return <CheckResultBadge result="insufficient_evidence" />;
    case "excepted":
      return <StatusMark form="done" label="Excepted" />;
  }
}

function FindingChoiceList({
  findings,
  periodValid,
  previewFailed,
  disabled,
  atLimit,
  activeInspectFindingId,
  answerOfFinding,
  findPinnedCheck,
  canPinFinding,
  onReview,
  onUnpin,
}: {
  findings: readonly ProwlerFindingView[];
  periodValid: boolean;
  previewFailed: boolean;
  disabled: boolean;
  atLimit: boolean;
  activeInspectFindingId?: string;
  answerOfFinding: (finding: ProwlerFindingView) => RecordPeriod | undefined;
  findPinnedCheck: (checkId: string) => AuditSelection | undefined;
  canPinFinding: (finding: ProwlerFindingView) => boolean;
  onReview: (finding: ProwlerFindingView) => void;
  onUnpin?: (finding: ProwlerFindingView, selection: AuditSelection) => void;
}) {
  return (
    <DividerRows>
      {findings.map((finding) => {
        const pinnedCheck = findPinnedCheck(finding.checkId);
        const answer = answerOfFinding(finding);
        return (
          <InlineRow key={finding.id} justify="between" vAlign="start">
            <TightStack>
              <WrittenText>
                <Text weight="semibold">{finding.checkTitle}</Text>
              </WrittenText>
              <InlineFacts
                items={[
                  <MachineText type="supporting">
                    <bdi>
                      <BreakAtSeparators value={finding.prowlerCheckId} />
                    </bdi>
                  </MachineText>,
                  finding.region,
                  finding.service,
                  `Scan #${finding.scanId}`,
                  finding.scannerSuppressed ? `Muted in scanner (${finding.rawStatusCode})` : undefined,
                  <>Observed <CheckTimestamp value={finding.observedAt} /></>,
                ]}
              />
              <InlineRow>
                <FindingVerdictMark verdict={finding.effectiveVerdict} />
                {finding.superseded && <LifecycleText kind="record" state="superseded" />}
                {periodValid && <PeriodAnswerText answer={answer} failed={previewFailed} />}
                {pinnedCheck && <LifecycleText kind="pin" state="pinned" />}
              </InlineRow>
            </TightStack>

            <Actions stretchBelow="narrow">
              {pinnedCheck && onUnpin ? (
                <Button
                  type="button"
                  label={`Unpin Prowler finding ${finding.id}`}
                  variant="ghost"
                  size="sm"
                  isDisabled={disabled}
                  onClick={() => onUnpin(finding, pinnedCheck)}
                />
              ) : (
                <Button
                  type="button"
                  label={`Review Prowler finding ${finding.id}`}
                  variant="secondary"
                  size="sm"
                  aria-current={activeInspectFindingId === finding.id ? "true" : undefined}
                  isDisabled={!canPinFinding(finding)}
                  tooltip={periodValid && !disabled && !atLimit
                    ? reviewBlockedReason(answer, previewFailed)
                    : undefined}
                  onClick={() => onReview(finding)}
                />
              )}
            </Actions>
          </InlineRow>
        );
      })}
    </DividerRows>
  );
}

export function ProwlerEvidenceChoices({
  access,
  periodFrom,
  periodUntil,
  selected,
  selections = [],
  atLimit,
  disabled,
  onPin,
  onRemove,
  onPinCheck,
  onRemoveCheck,
  onAuthFailure,
}: PickerProps) {
  const {
    canReadScans,
    controlsState,
    recordsState,
    controlFindingsState,
    scansState,
    scanFindingsState,
    receiptState,
    resolvingFindingId,
    loadControls,
    loadRecords,
    loadControlFindings,
    browseControl,
    loadScans,
    loadScanFindings,
    loadFindingReceipt,
    clearFindingReceipt,
    resolveFindingForPin,
  } = useProwlerEvidenceCandidates(access, onAuthFailure);

  const [browseMode, setBrowseMode] = useState<BrowseMode>("controls");
  const [inspect, setInspect] = useState<InspectedCandidate>();
  const [pinError, setPinError] = useState("");
  const toast = useActionToast();
  const confirmHeadingRef = useRef<HTMLHeadingElement>(null);
  const resultsHeadingRef = useRef<HTMLHeadingElement>(null);
  const findingsHeadingRef = useRef<HTMLHeadingElement>(null);
  const previousInspect = useRef<{ key: string; kind: InspectedCandidate["kind"] } | undefined>(undefined);

  const readyRecords = recordsState.kind === "ready" ? recordsState : undefined;
  const readyControlFindings = controlFindingsState.kind === "ready" ? controlFindingsState : undefined;
  const readyScanFindings = scanFindingsState.kind === "ready" ? scanFindingsState : undefined;

  const periodRecords = useMemo<PeriodRecord[]>(() => {
    if (browseMode === "scans") {
      return readyScanFindings ? readyScanFindings.page.findings.map(findingPeriodRecord) : [];
    }
    const list: PeriodRecord[] = [];
    if (readyControlFindings) {
      for (const finding of readyControlFindings.data.findings) {
        list.push(findingPeriodRecord(finding));
      }
    }
    if (readyRecords) {
      for (const item of readyRecords.page.evidence) {
        list.push(periodRecord(readyRecords.control.id, item));
      }
    }
    return list;
  }, [browseMode, readyControlFindings, readyRecords, readyScanFindings]);

  const preview = usePeriodPreview({ periodFrom, periodUntil, records: periodRecords, onAuthFailure });
  const periodValid = preview.periodValid;
  const answerOf = (controlId: string, item: ProwlerEvidence) =>
    periodValid ? preview.answerFor(periodRecord(controlId, item)) : undefined;
  const answerOfFinding = (finding: ProwlerFindingView) =>
    periodValid ? preview.answerFor(findingPeriodRecord(finding)) : undefined;

  const activeControl =
    controlFindingsState.kind !== "idle"
      ? controlFindingsState.control
      : recordsState.kind !== "idle"
        ? recordsState.control
        : undefined;
  const activeScan = scanFindingsState.kind === "idle" ? undefined : scanFindingsState.scan;

  const activeInspect: InspectedCandidate | undefined = (() => {
    if (!inspect) return undefined;
    if (inspect.kind === "legacy") {
      if (
        browseMode === "controls"
        && recordsState.kind === "ready"
        && recordsState.control.id === inspect.controlId
        && recordsState.page.evidence.some(
          (item) => item.id === inspect.evidence.id && item.controlRevision === inspect.evidence.controlRevision,
        )
      ) {
        return inspect;
      }
      return undefined;
    }
    if (browseMode === "controls") {
      if (
        controlFindingsState.kind === "ready"
        && controlFindingsState.control.id === inspect.controlId
        && controlFindingsState.data.findings.some((item) => item.id === inspect.finding.id)
      ) {
        return inspect;
      }
      return undefined;
    }
    if (
      scanFindingsState.kind === "ready"
      && scanFindingsState.scan.id === inspect.finding.scanId
      && scanFindingsState.page.findings.some((item) => item.id === inspect.finding.id)
    ) {
      return inspect;
    }
    return undefined;
  })();

  const activeInspectMeta = activeInspect
    ? activeInspect.kind === "legacy"
      ? {
          kind: "legacy" as const,
          key: `legacy:${activeInspect.controlId}:${activeInspect.evidence.controlRevision}:${activeInspect.evidence.id}`,
        }
      : {
          kind: "finding" as const,
          key: `finding:${activeInspect.finding.scanId}:${activeInspect.finding.id}`,
        }
    : undefined;

  useLayoutEffect(() => {
    if (activeInspectMeta && activeInspectMeta.key !== previousInspect.current?.key) {
      confirmHeadingRef.current?.focus();
    } else if (!activeInspectMeta && previousInspect.current) {
      if (previousInspect.current.kind === "finding") {
        findingsHeadingRef.current?.focus();
      } else {
        resultsHeadingRef.current?.focus();
      }
    }
    previousInspect.current = activeInspectMeta;
  }, [activeInspectMeta]);

  function clearInspect() {
    setInspect(undefined);
    setPinError("");
    clearFindingReceipt();
  }

  function openFindingReview(finding: ProwlerFindingView, controlId?: string, controlTitle?: string) {
    setPinError("");
    setInspect({ kind: "finding", controlId, controlTitle, finding });
    void loadFindingReceipt(finding);
  }

  function findPinned(controlId: string, prowlerEvidenceId: string): PinnedProwlerCandidate | undefined {
    const key = prowlerRecordKey(controlId, prowlerEvidenceId);
    return selected.find(
      ({ selection }) => prowlerRecordKey(selection.controlId, selection.prowlerEvidenceId) === key,
    );
  }

  function findPinnedCheck(checkId: string): AuditSelection | undefined {
    return selections.find((selection) => selection.kind === "check" && selection.checkId === checkId);
  }

  function canPinCandidate(controlId: string, item: ProwlerEvidence): boolean {
    return (
      !disabled
      && !atLimit
      && answerOf(controlId, item)?.status === "in_period"
      && !findPinned(controlId, item.id)
    );
  }

  function canPinFinding(finding: ProwlerFindingView): boolean {
    return (
      !disabled
      && !atLimit
      && Boolean(onPinCheck)
      && answerOfFinding(finding)?.status === "in_period"
      && !findPinnedCheck(finding.checkId)
    );
  }

  async function handlePinFinding(finding: ProwlerFindingView) {
    if (!canPinFinding(finding) || !onPinCheck) return;
    setPinError("");
    const result = await resolveFindingForPin(finding);
    if (!result.ok) {
      if (result.message) setPinError(result.message);
      return;
    }
    onPinCheck(result.selection, result.label);
    toast.done(`Pinned Prowler finding ${finding.id} (${finding.prowlerCheckId}).`);
    clearInspect();
  }

  function handleUnpinFinding(finding: ProwlerFindingView, selection: AuditSelection) {
    onRemoveCheck?.(selection);
    toast.done(`Removed Prowler finding ${finding.id} (${finding.prowlerCheckId}).`);
  }

  function handleBrowseModeChange(next: string) {
    const mode: BrowseMode = next === "scans" ? "scans" : "controls";
    if (mode === browseMode) return;
    clearInspect();
    setBrowseMode(mode);
    if (mode === "scans" && scansState.kind === "idle") {
      void loadScans(null);
    }
  }

  const loadedRecords = readyRecords?.page.evidence ?? [];
  const loadedAnswers = readyRecords ? loadedRecords.map((item) => answerOf(readyRecords.control.id, item)) : [];
  const noneInPeriod =
    loadedAnswers.length > 0
    && loadedAnswers.every((answer) => answer !== undefined && answer.status !== "in_period");

  const loadedControlFindings = readyControlFindings?.data.findings ?? [];
  const controlFindingAnswers = loadedControlFindings.map(answerOfFinding);
  const noneControlFindingsInPeriod =
    controlFindingAnswers.length > 0
    && controlFindingAnswers.every((answer) => answer !== undefined && answer.status !== "in_period");

  const loadedScanFindings = readyScanFindings?.page.findings ?? [];
  const scanFindingAnswers = loadedScanFindings.map(answerOfFinding);
  const noneScanFindingsInPeriod =
    scanFindingAnswers.length > 0
    && scanFindingAnswers.every((answer) => answer !== undefined && answer.status !== "in_period");

  const activeLegacyAnswer =
    activeInspect?.kind === "legacy" ? answerOf(activeInspect.controlId, activeInspect.evidence) : undefined;
  const activeFindingAnswer =
    activeInspect?.kind === "finding" ? answerOfFinding(activeInspect.finding) : undefined;
  const activeReceipt =
    activeInspect?.kind === "finding"
    && receiptState.kind === "ready"
    && receiptState.findingId === activeInspect.finding.id
      ? receiptState.receipt
      : undefined;
  const activeReceiptError =
    activeInspect?.kind === "finding"
    && receiptState.kind === "error"
    && receiptState.findingId === activeInspect.finding.id
      ? receiptState.message
      : undefined;
  const activeReceiptLoading =
    activeInspect?.kind === "finding"
    && receiptState.kind === "loading"
    && receiptState.findingId === activeInspect.finding.id;

  const suppressDuplicateControlFindingsUnavailable =
    controlFindingsState.kind === "error"
    && Boolean(controlFindingsState.unavailable)
    && recordsState.kind === "error"
    && Boolean(recordsState.unavailable);

  return (
    <ContentStack
      as="section"
      aria-label="Prowler scanner results choices"
    >
      {controlsState.kind === "demo_workspace" && (
        <Banner
          status="warning"
          role="status"
          title="Prowler scanner results are unavailable in the demo workspace."
        />
      )}

      {controlsState.kind !== "demo_workspace" && canReadScans && Boolean(onPinCheck) && (
        <Selector
          label="Browse Prowler results by"
          options={[
            { value: "controls", label: "By control" },
            { value: "scans", label: "By imported scan" },
          ]}
          value={browseMode}
          onChange={handleBrowseModeChange}
          isDisabled={disabled}
        />
      )}

      {controlsState.kind !== "demo_workspace" && !periodValid && (
        <Banner
          status="warning"
          role="status"
          title="Set a valid UTC observation period before pinning Prowler results."
          description="Enter a period start before the exclusive period end to evaluate observed UTC dates."
        />
      )}

      {preview.failed && <PeriodCheckFailure onRetry={preview.retry} />}

      {controlsState.kind !== "demo_workspace" && atLimit && (
        <Banner
          status="warning"
          role="status"
          title="Selection limit reached (50 / 50)."
          description="Remove an existing selection before pinning another Prowler result."
        />
      )}

      {browseMode === "controls" && (
        <>
          {controlsState.kind === "loading" && <Spinner label="Loading controls" />}

          {controlsState.kind === "error" && (
            <Banner
              status="error"
              role="alert"
              title={controlsState.message}
              endContent={
                <Button
                  type="button"
                  label="Retry"
                  variant="secondary"
                  isDisabled={disabled}
                  onClick={() => void loadControls(null)}
                />
              }
            />
          )}

          {controlsState.kind === "ready" && (
            <>
              <InlineRow justify="between">
                <Text type="label">Workspace controls</Text>
                <Button
                  type="button"
                  label="Reload controls"
                  variant="ghost"
                  size="sm"
                  isDisabled={disabled || controlsState.pagingStatus === "loading"}
                  onClick={() => {
                    void loadControls(null);
                  }}
                />
              </InlineRow>

              {controlsState.page.controls.length === 0 && (
                <Text as="p" color="secondary">No controls are available in this workspace.</Text>
              )}

              {controlsState.page.controls.length > 0 && (
                <DividerRows>
                  {controlsState.page.controls.map((control) => (
                    <InlineRow key={control.id} justify="between">
                      <TightStack>
                        <WrittenText>
                          <Text weight="semibold">{control.title}</Text>
                        </WrittenText>
                        <Text type="supporting" color="secondary" hasTabularNumbers>
                          Current revision {control.revision}
                        </Text>
                      </TightStack>
                      <Actions stretchBelow="narrow">
                        <Button
                          type="button"
                          label={`Browse Prowler results for ${control.title}`}
                          variant="secondary"
                          size="sm"
                          aria-current={activeControl?.id === control.id ? "true" : undefined}
                          isDisabled={disabled}
                          onClick={() => {
                            clearInspect();
                            browseControl(control);
                          }}
                        />
                      </Actions>
                    </InlineRow>
                  ))}
                </DividerRows>
              )}

              {controlsState.pagingStatus === "error" && (
                <Banner
                  status="error"
                  role="alert"
                  title="Could not load older controls."
                  endContent={
                    <Button
                      type="button"
                      label="Retry"
                      variant="secondary"
                      isDisabled={disabled}
                      onClick={() => void loadControls(controlsState.page.nextBefore)}
                    />
                  }
                />
              )}

              {controlsState.page.nextBefore && controlsState.pagingStatus !== "error" && (
                <Actions stretchBelow="narrow">
                  <Button
                    type="button"
                    label="Load older controls"
                    variant="secondary"
                    size="sm"
                    isLoading={controlsState.pagingStatus === "loading"}
                    isDisabled={disabled}
                    onClick={() => void loadControls(controlsState.page.nextBefore)}
                  />
                </Actions>
              )}
            </>
          )}

          {controlFindingsState.kind === "loading" && (
            <Spinner label={`Loading Prowler scan findings for ${controlFindingsState.control.title}`} />
          )}

          {controlFindingsState.kind === "error" && !suppressDuplicateControlFindingsUnavailable && (
            <Banner
              status="error"
              role="alert"
              title={controlFindingsState.message}
              endContent={
                <InlineRow>
                  <Button
                    type="button"
                    label="Retry"
                    variant="secondary"
                    isDisabled={disabled}
                    onClick={() => {
                      clearInspect();
                      void loadControlFindings(controlFindingsState.control, null);
                    }}
                  />
                  {controlFindingsState.unavailable && (
                    <Button
                      type="button"
                      label="Reload controls"
                      variant="ghost"
                      isDisabled={disabled}
                      onClick={() => void loadControls(null)}
                    />
                  )}
                </InlineRow>
              }
            />
          )}

          {controlFindingsState.kind === "ready" && loadedControlFindings.length > 0 && (
            <ContentStack>
              <InlineRow justify="between">
                <Heading level={3} accessibilityLevel={3} ref={findingsHeadingRef} tabIndex={-1}>
                  Prowler scan findings for {controlFindingsState.control.title}
                </Heading>
                <Button
                  type="button"
                  label="Reload scan findings"
                  variant="ghost"
                  size="sm"
                  isDisabled={disabled || controlFindingsState.pagingStatus === "loading"}
                  onClick={() => {
                    clearInspect();
                    void loadControlFindings(controlFindingsState.control, null);
                  }}
                />
              </InlineRow>

              {noneControlFindingsInPeriod && (
                <Text as="p" color="secondary">
                  None of the loaded Prowler scan findings for this control fall within the selected UTC period.
                </Text>
              )}

              <FindingChoiceList
                findings={loadedControlFindings}
                periodValid={periodValid}
                previewFailed={preview.failed}
                disabled={disabled}
                atLimit={atLimit}
                activeInspectFindingId={activeInspect?.kind === "finding" ? activeInspect.finding.id : undefined}
                answerOfFinding={answerOfFinding}
                findPinnedCheck={findPinnedCheck}
                canPinFinding={canPinFinding}
                onReview={(finding) =>
                  openFindingReview(finding, controlFindingsState.control.id, controlFindingsState.control.title)
                }
                onUnpin={onRemoveCheck ? handleUnpinFinding : undefined}
              />

              {controlFindingsState.pagingStatus === "error" && (
                <Banner
                  status="error"
                  role="alert"
                  title="Could not load more Prowler scan findings."
                  endContent={
                    <Button
                      type="button"
                      label="Retry"
                      variant="secondary"
                      isDisabled={disabled}
                      onClick={() =>
                        void loadControlFindings(controlFindingsState.control, controlFindingsState.data.nextAfter)
                      }
                    />
                  }
                />
              )}

              {controlFindingsState.data.nextAfter && controlFindingsState.pagingStatus !== "error" && (
                <Actions stretchBelow="narrow">
                  <Button
                    type="button"
                    label="Load more Prowler findings"
                    variant="secondary"
                    size="sm"
                    isLoading={controlFindingsState.pagingStatus === "loading"}
                    isDisabled={disabled}
                    onClick={() =>
                      void loadControlFindings(controlFindingsState.control, controlFindingsState.data.nextAfter)
                    }
                  />
                </Actions>
              )}
            </ContentStack>
          )}

          {recordsState.kind === "loading" && (
            <Spinner label={`Loading Prowler scanner results for ${recordsState.control.title}`} />
          )}

          {recordsState.kind === "error" && (
            <Banner
              status="error"
              role="alert"
              title={recordsState.message}
              endContent={
                <InlineRow>
                  <Button
                    type="button"
                    label="Retry"
                    variant="secondary"
                    isDisabled={disabled}
                    onClick={() => {
                      clearInspect();
                      void loadRecords(recordsState.control, null);
                    }}
                  />
                  {recordsState.unavailable && (
                    <Button
                      type="button"
                      label="Reload controls"
                      variant="ghost"
                      isDisabled={disabled}
                      onClick={() => void loadControls(null)}
                    />
                  )}
                </InlineRow>
              }
            />
          )}

          {recordsState.kind === "ready"
            && (loadedRecords.length > 0 || (controlFindingsState.kind !== "loading" && loadedControlFindings.length === 0)) && (
            <ContentStack>
              <InlineRow justify="between">
                <Heading level={3} accessibilityLevel={3} ref={resultsHeadingRef} tabIndex={-1}>
                  Retained Prowler results for {recordsState.control.title}
                </Heading>
                <Button
                  type="button"
                  label="Reload Prowler results"
                  variant="ghost"
                  size="sm"
                  isDisabled={disabled || recordsState.pagingStatus === "loading"}
                  onClick={() => {
                    clearInspect();
                    void loadRecords(recordsState.control, null);
                  }}
                />
              </InlineRow>

              {loadedRecords.length === 0 ? (
                <Text as="p" color="secondary">
                  No Prowler scanner results have been attached to this control.
                </Text>
              ) : (
                <>
                  {noneInPeriod && (
                    <Text as="p" color="secondary">
                      None of the loaded Prowler results for this control fall within the selected UTC period.
                    </Text>
                  )}

                  <DividerRows>
                    {loadedRecords.map((item) => {
                      const pinnedItem = findPinned(recordsState.control.id, item.id);
                      const revisionTag =
                        item.controlRevision === recordsState.control.revision
                          ? "current revision"
                          : item.controlRevision < recordsState.control.revision
                            ? "earlier revision"
                            : "newer revision";
                      return (
                        <InlineRow key={item.id} justify="between" vAlign="start">
                          <TightStack>
                            <WrittenText>
                              <Text weight="semibold">
                                Prowler {item.scannerVersion} · <BreakAtSeparators value={item.checkId} />
                              </Text>
                            </WrittenText>
                            <Text type="supporting" color="secondary" hasTabularNumbers>
                              Revision {item.controlRevision} ({revisionTag}) · Observed <CheckTimestamp value={item.observedAt} />
                            </Text>
                            <InlineRow>
                              <ScannerVerdictText verdict={item.reportedVerdict} />
                              <ScannerCoverageText coverage={item.reportedCoverage} />
                              <ImportFreshnessText freshness={item.freshnessAtImport} />
                              {periodValid && <PeriodAnswerText answer={answerOf(recordsState.control.id, item)} failed={preview.failed} />}
                              {pinnedItem && <LifecycleText kind="pin" state="pinned" />}
                            </InlineRow>
                          </TightStack>

                          <Actions stretchBelow="narrow">
                            {pinnedItem ? (
                              <Button
                                type="button"
                                label={`Unpin Prowler result ${item.id}`}
                                variant="ghost"
                                size="sm"
                                isDisabled={disabled}
                                onClick={() => {
                                  onRemove(pinnedItem);
                                  toast.done(
                                    `Removed Prowler result ${item.id} for control ${recordsState.control.id}.`,
                                  );
                                }}
                              />
                            ) : (
                              <Button
                                type="button"
                                label={`Review Prowler result ${item.id}`}
                                variant="secondary"
                                size="sm"
                                aria-current={
                                  activeInspect?.kind === "legacy"
                                  && activeInspect.evidence.id === item.id
                                  && activeInspect.controlId === recordsState.control.id
                                    ? "true"
                                    : undefined
                                }
                                isDisabled={!canPinCandidate(recordsState.control.id, item)}
                                tooltip={periodValid && !disabled && !atLimit
                                  ? reviewBlockedReason(answerOf(recordsState.control.id, item), preview.failed)
                                  : undefined}
                                onClick={() => {
                                  clearFindingReceipt();
                                  setPinError("");
                                  setInspect({
                                    kind: "legacy",
                                    controlId: recordsState.control.id,
                                    controlTitle: recordsState.control.title,
                                    evidence: item,
                                  });
                                }}
                              />
                            )}
                          </Actions>
                        </InlineRow>
                      );
                    })}
                  </DividerRows>
                </>
              )}

              {recordsState.pagingStatus === "error" && (
                <Banner
                  status="error"
                  role="alert"
                  title="Could not load older Prowler scanner results."
                  endContent={
                    <Button
                      type="button"
                      label="Retry"
                      variant="secondary"
                      isDisabled={disabled}
                      onClick={() => void loadRecords(recordsState.control, recordsState.page.nextBefore)}
                    />
                  }
                />
              )}

              {recordsState.page.nextBefore && recordsState.pagingStatus !== "error" && (
                <Actions stretchBelow="narrow">
                  <Button
                    type="button"
                    label="Load older Prowler results"
                    variant="secondary"
                    size="sm"
                    isLoading={recordsState.pagingStatus === "loading"}
                    isDisabled={disabled}
                    onClick={() => void loadRecords(recordsState.control, recordsState.page.nextBefore)}
                  />
                </Actions>
              )}
            </ContentStack>
          )}
        </>
      )}

      {browseMode === "scans" && (
        <>
          {scansState.kind === "unauthorized" && (
            <Banner
              status="warning"
              role="status"
              title="Prowler scan imports require operator workspace access."
            />
          )}

          {scansState.kind === "loading" && <Spinner label="Loading imported Prowler scans" />}

          {scansState.kind === "error" && (
            <Banner
              status="error"
              role="alert"
              title={scansState.message}
              endContent={
                <Button
                  type="button"
                  label="Retry"
                  variant="secondary"
                  isDisabled={disabled}
                  onClick={() => void loadScans(null)}
                />
              }
            />
          )}

          {scansState.kind === "ready" && (
            <>
              <InlineRow justify="between">
                <Text type="label">Imported Prowler scans</Text>
                <Button
                  type="button"
                  label="Reload scans"
                  variant="ghost"
                  size="sm"
                  isDisabled={disabled || scansState.pagingStatus === "loading"}
                  onClick={() => void loadScans(null)}
                />
              </InlineRow>

              {scansState.page.imports.length === 0 && (
                <Text as="p" color="secondary">
                  No Prowler scans have been imported in this workspace.
                </Text>
              )}

              {scansState.page.imports.length > 0 && (
                <DividerRows>
                  {scansState.page.imports.map((scan) => (
                    <InlineRow key={scan.id} justify="between">
                      <TightStack>
                        <WrittenText>
                          <Text weight="semibold">
                            Scan #{scan.id} · <BreakAtSeparators value={scan.fileName} />
                          </Text>
                        </WrittenText>
                        <InlineFacts
                          items={[
                            `Prowler ${scan.scannerVersion}`,
                            <>AWS account <MachineText type="supporting"><bdi>{scan.accountId}</bdi></MachineText></>,
                            `${scan.findingCount} ${scan.findingCount === 1 ? "finding" : "findings"}`,
                            <>Observed <CheckTimestamp value={scan.observedAt} /></>,
                          ]}
                        />
                      </TightStack>
                      <Actions stretchBelow="narrow">
                        <Button
                          type="button"
                          label={`Browse findings in scan ${scan.id}`}
                          variant="secondary"
                          size="sm"
                          aria-current={activeScan?.id === scan.id ? "true" : undefined}
                          isDisabled={disabled}
                          onClick={() => {
                            clearInspect();
                            void loadScanFindings(scan, null);
                          }}
                        />
                      </Actions>
                    </InlineRow>
                  ))}
                </DividerRows>
              )}

              {scansState.pagingStatus === "error" && (
                <Banner
                  status="error"
                  role="alert"
                  title="Could not load older Prowler scans."
                  endContent={
                    <Button
                      type="button"
                      label="Retry"
                      variant="secondary"
                      isDisabled={disabled}
                      onClick={() => void loadScans(scansState.page.nextAfter)}
                    />
                  }
                />
              )}

              {scansState.page.nextAfter && scansState.pagingStatus !== "error" && (
                <Actions stretchBelow="narrow">
                  <Button
                    type="button"
                    label="Load more scans"
                    variant="secondary"
                    size="sm"
                    isLoading={scansState.pagingStatus === "loading"}
                    isDisabled={disabled}
                    onClick={() => void loadScans(scansState.page.nextAfter)}
                  />
                </Actions>
              )}
            </>
          )}

          {scanFindingsState.kind === "loading" && (
            <Spinner label={`Loading findings for scan ${scanFindingsState.scan.id}`} />
          )}

          {scanFindingsState.kind === "error" && (
            <Banner
              status="error"
              role="alert"
              title={scanFindingsState.message}
              endContent={
                <InlineRow>
                  <Button
                    type="button"
                    label="Retry"
                    variant="secondary"
                    isDisabled={disabled}
                    onClick={() => {
                      clearInspect();
                      void loadScanFindings(scanFindingsState.scan, null);
                    }}
                  />
                  {scanFindingsState.unavailable && (
                    <Button
                      type="button"
                      label="Reload scans"
                      variant="ghost"
                      isDisabled={disabled}
                      onClick={() => void loadScans(null)}
                    />
                  )}
                </InlineRow>
              }
            />
          )}

          {scanFindingsState.kind === "ready" && (
            <ContentStack>
              <InlineRow justify="between">
                <Heading level={3} accessibilityLevel={3} ref={findingsHeadingRef} tabIndex={-1}>
                  Findings in scan #{scanFindingsState.scan.id}
                </Heading>
                <Button
                  type="button"
                  label="Reload scan findings"
                  variant="ghost"
                  size="sm"
                  isDisabled={disabled || scanFindingsState.pagingStatus === "loading"}
                  onClick={() => {
                    clearInspect();
                    void loadScanFindings(scanFindingsState.scan, null);
                  }}
                />
              </InlineRow>

              {loadedScanFindings.length === 0 ? (
                <Text as="p" color="secondary">
                  No findings were recorded in this Prowler scan.
                </Text>
              ) : (
                <>
                  {noneScanFindingsInPeriod && (
                    <Text as="p" color="secondary">
                      None of the loaded findings in this scan fall within the selected UTC period.
                    </Text>
                  )}

                  <FindingChoiceList
                    findings={loadedScanFindings}
                    periodValid={periodValid}
                    previewFailed={preview.failed}
                    disabled={disabled}
                    atLimit={atLimit}
                    activeInspectFindingId={activeInspect?.kind === "finding" ? activeInspect.finding.id : undefined}
                    answerOfFinding={answerOfFinding}
                    findPinnedCheck={findPinnedCheck}
                    canPinFinding={canPinFinding}
                    onReview={(finding) => openFindingReview(finding)}
                    onUnpin={onRemoveCheck ? handleUnpinFinding : undefined}
                  />
                </>
              )}

              {scanFindingsState.pagingStatus === "error" && (
                <Banner
                  status="error"
                  role="alert"
                  title="Could not load more findings for this Prowler scan."
                  endContent={
                    <Button
                      type="button"
                      label="Retry"
                      variant="secondary"
                      isDisabled={disabled}
                      onClick={() =>
                        void loadScanFindings(scanFindingsState.scan, scanFindingsState.page.nextAfter)
                      }
                    />
                  }
                />
              )}

              {scanFindingsState.page.nextAfter && scanFindingsState.pagingStatus !== "error" && (
                <Actions stretchBelow="narrow">
                  <Button
                    type="button"
                    label="Load more Prowler findings"
                    variant="secondary"
                    size="sm"
                    isLoading={scanFindingsState.pagingStatus === "loading"}
                    isDisabled={disabled}
                    onClick={() =>
                      void loadScanFindings(scanFindingsState.scan, scanFindingsState.page.nextAfter)
                    }
                  />
                </Actions>
              )}
            </ContentStack>
          )}
        </>
      )}

      {activeInspect?.kind === "legacy" && (
        <>
          <Divider />
          <ContentStack
            as="section"
            aria-labelledby="pin-prowler-evidence-heading"
          >
            <Heading level={3} accessibilityLevel={3} id="pin-prowler-evidence-heading" ref={confirmHeadingRef} tabIndex={-1}>
              Confirm Prowler scanner result
            </Heading>
            <ProwlerEvidenceMetadata
              controlId={activeInspect.controlId}
              controlTitle={activeInspect.controlTitle}
              evidence={activeInspect.evidence}
              periodAnswer={periodValid ? activeLegacyAnswer ?? null : undefined}
              periodFailed={preview.failed}
              showDisclaimer
            />
            {activeLegacyAnswer?.status === "outside_period" && (
              <Banner
                status="warning"
                role="status"
                title="This Prowler result is outside the selected UTC period and cannot be pinned."
              />
            )}
            {atLimit && !findPinned(activeInspect.controlId, activeInspect.evidence.id) && (
              <Banner
                status="warning"
                role="status"
                title="Selection limit reached (50 / 50). Remove an item before pinning this result."
              />
            )}
            <Actions stretchBelow="narrow">
              <Button
                type="button"
                label="Pin Prowler result"
                variant="secondary"
                isDisabled={!canPinCandidate(activeInspect.controlId, activeInspect.evidence)}
                onClick={() => {
                  if (!canPinCandidate(activeInspect.controlId, activeInspect.evidence)) return;
                  onPin({
                    selection: {
                      controlId: activeInspect.controlId,
                      controlRevision: activeInspect.evidence.controlRevision,
                      prowlerEvidenceId: activeInspect.evidence.id,
                    },
                    evidence: activeInspect.evidence,
                    controlTitle: activeInspect.controlTitle,
                  });
                  toast.done(
                    `Pinned Prowler result ${activeInspect.evidence.id} for control ${activeInspect.controlId} (revision ${activeInspect.evidence.controlRevision}).`,
                  );
                  clearInspect();
                }}
              />
              <Button
                type="button"
                label="Cancel review"
                variant="ghost"
                isDisabled={disabled}
                onClick={clearInspect}
              />
            </Actions>
          </ContentStack>
        </>
      )}

      {activeInspect?.kind === "finding" && (
        <>
          <Divider />
          <ContentStack
            as="section"
            aria-labelledby="pin-prowler-finding-heading"
          >
            <Heading level={3} accessibilityLevel={3} id="pin-prowler-finding-heading" ref={confirmHeadingRef} tabIndex={-1}>
              Confirm Prowler scan finding
            </Heading>
            <ProwlerFindingMetadata
              finding={activeInspect.finding}
              controlId={activeInspect.controlId}
              controlTitle={activeInspect.controlTitle}
              receipt={activeReceipt}
              periodAnswer={periodValid ? activeFindingAnswer ?? null : undefined}
              periodFailed={preview.failed}
              showDisclaimer
            />
            {activeReceiptLoading && (
              <Text as="p" color="secondary">Loading verification metadata...</Text>
            )}
            {activeReceiptError && (
              <Banner
                status="warning"
                role="status"
                title={activeReceiptError}
              />
            )}
            {activeFindingAnswer?.status === "outside_period" && (
              <Banner
                status="warning"
                role="status"
                title="This Prowler finding is outside the selected UTC period and cannot be pinned."
              />
            )}
            {atLimit && !findPinnedCheck(activeInspect.finding.checkId) && (
              <Banner
                status="warning"
                role="status"
                title="Selection limit reached (50 / 50). Remove an item before pinning this finding."
              />
            )}
            {pinError && (
              <Banner
                status="error"
                role="alert"
                title={pinError}
              />
            )}
            <Actions stretchBelow="narrow">
              <Button
                type="button"
                label="Pin Prowler finding"
                variant="secondary"
                isLoading={resolvingFindingId === activeInspect.finding.id}
                isDisabled={!canPinFinding(activeInspect.finding) || resolvingFindingId !== null}
                onClick={() => void handlePinFinding(activeInspect.finding)}
              />
              <Button
                type="button"
                label="Cancel review"
                variant="ghost"
                isDisabled={disabled || resolvingFindingId !== null}
                onClick={clearInspect}
              />
            </Actions>
          </ContentStack>
        </>
      )}
    </ContentStack>
  );
}

export default function CreateEngagementProwler(props: PickerProps) {
  const [open, setOpen] = useState(false);
  const prowlerCheckCount = (props.selections ?? []).filter(
    (selection) => selection.kind === "check" && selection.checkId.startsWith("prowler-"),
  ).length;
  const totalSelected = props.selected.length + prowlerCheckCount;

  return (
    <ContentStack as="section" aria-labelledby="create-engagement-prowler-heading">
      <TightStack>
        <InlineRow justify="between">
          <Heading level={3} accessibilityLevel={2} id="create-engagement-prowler-heading">
            Prowler scanner results{totalSelected > 0 ? ` (${totalSelected} selected)` : ""}
          </Heading>
          <Actions stretchBelow="narrow">
            <Button
              type="button"
              label={open ? "Hide Prowler results" : "Choose Prowler results"}
              variant="secondary"
              aria-expanded={open}
              aria-controls={open ? "create-engagement-prowler-picker" : undefined}
              isDisabled={props.disabled}
              onClick={() => setOpen((current) => !current)}
            />
          </Actions>
        </InlineRow>
        <Text as="p" color="secondary">
          Pin Prowler scan findings or retained single-check results. Observed UTC dates must fall within the engagement period. Scanner verdicts, coverage, and freshness remain separate from control readiness and reviewer disposition.
        </Text>
      </TightStack>
      {open && (
        <ContentStack id="create-engagement-prowler-picker">
          <ProwlerEvidenceChoices {...props} />
        </ContentStack>
      )}
    </ContentStack>
  );
}
