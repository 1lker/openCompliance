import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useMemo, useState, type ReactNode } from "react";
import type { ApiError, CheckSummary } from "../api";
import { formatDate } from "../ui/format";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { Identifier } from "../ui/Identifier";
import { LifecycleText, lifecycleEntry } from "../ui/status/LifecycleText";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";
import { PeriodAnswerText, PeriodCheckFailure, RefusedMarker } from "./EngagementStates";
import {
  formatSelectionLabel,
  isValidSha256,
  pinnedSelectionLabel,
  manualRecord,
  periodKey,
  prowlerRecord,
  prowlerSelectionKey,
  selectionKey,
  selectionMatches,
  selectionRecord,
  type SelectionTitles,
} from "./helpers";
import type {
  AuditSelection,
  CheckCandidateState,
  FindingCandidateState,
  PeriodRecord,
  PinnedProwlerCandidate,
  RecordPeriod,
  SelectedManualEvidence,
} from "./types";
import { usePeriodPreview } from "./usePeriodPreview";

/**
 * One selected record. The remove control sits under the details so a narrow screen gives the
 * digest and period answer the full row width; a refused row is a focus target for the form banner.
 */
function SelectedRow({
  label,
  detail,
  answer,
  failed,
  removeLabel,
  isDisabled,
  onRemove,
}: {
  label: ReactNode;
  detail?: ReactNode;
  answer?: { answer?: RecordPeriod; refused?: RecordPeriod };
  failed: boolean;
  removeLabel: string;
  isDisabled: boolean;
  onRemove: () => void;
}) {
  const refused = answer?.refused;
  return (
    <ListItem
      label={label}
      description={(
        <VStack
          gap={1}
          hAlign="start"
          className={refused ? "engagements-row-refused" : undefined}
          tabIndex={refused ? -1 : undefined}
          data-refused-row={refused ? "" : undefined}
        >
          {detail}
          {answer && <RowPeriod answer={answer.answer} refused={refused} failed={failed} />}
          <Button label={removeLabel} variant="secondary" size="sm" isDisabled={isDisabled} onClick={onRemove} />
        </VStack>
      )}
    />
  );
}

/** Period answer and refusal marker shown on a row, with the server's wording of both. */
function RowPeriod({ answer, refused, failed }: { answer?: RecordPeriod; refused?: RecordPeriod; failed: boolean }) {
  return (
    <HStack gap={2} wrap="wrap" vAlign="center" className="engagements-period-line">
      <PeriodAnswerText answer={refused ?? answer} failed={failed} />
      {refused && <RefusedMarker />}
    </HStack>
  );
}

export function CreateEngagementSelectionPicker({
  periodFrom,
  periodUntil,
  selections,
  canonicalSelections,
  selectionLabels,
  manualEvidence,
  prowlerEvidence,
  statementSelected,
  windowSelected,
  manualEvidencePicker,
  checkState,
  findingState,
  submitting,
  onToggleCheck,
  onSearchChecks,
  onLoadMoreChecks,
  onLoadFindingReports,
  onLoadMoreFindings,
  onAddSelection,
  onRemoveSelection,
  onRemoveManualEvidence,
  onRemoveProwlerEvidence,
  refusals,
  onAuthFailure,
}: {
  periodFrom: string;
  periodUntil: string;
  selections: AuditSelection[];
  canonicalSelections: AuditSelection[];
  /** Titles of the selected items the pickers named when they were selected. */
  selectionLabels: SelectionTitles;
  manualEvidence: SelectedManualEvidence[];
  prowlerEvidence: readonly PinnedProwlerCandidate[];
  statementSelected: boolean;
  windowSelected: boolean;
  manualEvidencePicker: ReactNode;
  checkState: CheckCandidateState;
  findingState: FindingCandidateState;
  submitting: boolean;
  onToggleCheck: (check: CheckSummary) => void;
  onSearchChecks: (search: string) => void;
  onLoadMoreChecks: () => void;
  onLoadFindingReports: (findingId: string, beforeRevision?: number) => void;
  onLoadMoreFindings: () => void;
  onAddSelection: (selection: AuditSelection, label?: string) => void;
  onRemoveSelection: (selection: AuditSelection) => void;
  onRemoveManualEvidence: (item: SelectedManualEvidence) => void;
  onRemoveProwlerEvidence: (item: PinnedProwlerCandidate) => void;
  refusals: ReadonlyMap<string, RecordPeriod>;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [pickerSource, setPickerSource] = useState<"checks" | "findings" | "manual" | "manual-evidence">("checks");
  const [searchDraft, setSearchDraft] = useState(checkState.search);
  const [manualKind, setManualKind] = useState<"check" | "report">("check");
  const [manualCheckId, setManualCheckId] = useState("");
  const [manualDigest, setManualDigest] = useState("");
  const [manualFindingId, setManualFindingId] = useState("");
  const [manualReportId, setManualReportId] = useState("");
  const [manualError, setManualError] = useState("");
  const listedSelectionCount = canonicalSelections.length + manualEvidence.length + prowlerEvidence.length;
  const count = listedSelectionCount + Number(statementSelected) + Number(windowSelected);
  const atLimit = count >= 50;
  const records = useMemo<PeriodRecord[]>(() => [
    ...checkState.checks.map((check): PeriodRecord => ({ kind: "check", checkId: check.id })),
    ...Object.values(findingState.detailsByFinding).flatMap((details) => details.reports.map(
      (report): PeriodRecord => ({ kind: "report", findingId: report.findingId, reportId: report.id }),
    )),
    ...canonicalSelections.map(selectionRecord),
    ...manualEvidence.map(manualRecord),
    ...prowlerEvidence.map(prowlerRecord),
  ], [canonicalSelections, checkState.checks, findingState.detailsByFinding, manualEvidence, prowlerEvidence]);
  const preview = usePeriodPreview({ periodFrom, periodUntil, records, onAuthFailure });
  const answerFor = (record: PeriodRecord) => preview.periodValid ? preview.answerFor(record) : undefined;
  const refusalFor = (record: PeriodRecord) => refusals.get(periodKey(record));

  function addManualSelection() {
    setManualError("");
    if (atLimit) {
      setManualError("At most 50 selections can be included in one engagement.");
      return;
    }
    if (manualKind === "check") {
      const checkId = manualCheckId.trim();
      const digest = manualDigest.trim();
      if (!checkId || !isValidSha256(digest)) {
        setManualError("Enter a check ID and a valid sha256: evidence revision digest.");
        return;
      }
      onAddSelection({ kind: "check", checkId, evidenceRevisionDigest: digest });
      setManualCheckId("");
      setManualDigest("");
    } else {
      const findingId = manualFindingId.trim();
      const reportId = manualReportId.trim();
      if (!findingId || !reportId) {
        setManualError("Enter both a finding ID and a report ID.");
        return;
      }
      onAddSelection({ kind: "report", findingId, reportId });
      setManualFindingId("");
      setManualReportId("");
    }
  }

  return (
    <VStack gap={3} aria-labelledby="selection-picker-heading">
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={3} id="selection-picker-heading">
          Pin evidence selections ({count} / 50)
        </Heading>
        <SegmentedControl
          label="Evidence source"
          value={pickerSource}
          onChange={(value) => {
            if (value === "checks" || value === "findings" || value === "manual" || value === "manual-evidence") {
              setPickerSource(value);
            }
          }}
        >
          <SegmentedControlItem value="checks" label="Checks" />
          <SegmentedControlItem value="findings" label="External reports" />
          <SegmentedControlItem value="manual-evidence" label="Manual evidence" />
          <SegmentedControlItem value="manual" label="Manual input" />
        </SegmentedControl>
      </HStack>

      {preview.failed && <PeriodCheckFailure onRetry={preview.retry} />}

      {pickerSource === "checks" && (
        <VStack gap={3} className="engagements-subpanel">
          <Text type="supporting" color="secondary">
            Selecting a check resolves its exact revision digest from check review. GitHub captures use their UTC merge date when checked by the server.
          </Text>
          <TextInput
            label="Search checks"
            description="Matches the check title or repository. Press Enter to search."
            type="search"
            enterKeyHint="search"
            hasClear
            value={searchDraft}
            onChange={(text) => {
              setSearchDraft(text);
              if (text === "") onSearchChecks("");
            }}
            onEnter={() => onSearchChecks(searchDraft)}
          />
          {checkState.loading && <Spinner label="Loading workspace checks" />}
          {checkState.error && <Banner status="error" role="alert" title={checkState.error} />}
          {!checkState.loading && checkState.checks.length === 0 && (
            <Text as="p" color="secondary">
              {checkState.search.trim() ? "No checks match this search." : "No workspace checks are available."}
            </Text>
          )}
          {checkState.checks.map((check) => {
            const isSelected = selections.some(
              (entry) => entry.kind === "check" && entry.checkId === check.id,
            );
            const answer = answerFor({ kind: "check", checkId: check.id });
            return (
              <div key={check.id} className="engagements-picker-row">
                <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                  <VStack gap={1} className="engagements-picker-details">
                    <Text type="label" weight="semibold">{check.title}</Text>
                    <HStack gap={2} wrap="wrap" vAlign="center">
                      <Code color="secondary" className="engagements-code">
                        <bdi>{check.repository}</bdi>
                      </Code>
                      <CheckResultBadge result={check.status} />
                      {preview.periodValid && <PeriodAnswerText answer={answer} failed={preview.failed} />}
                    </HStack>
                  </VStack>
                  <Button
                    label={isSelected ? `Remove ${check.title}` : `Select ${check.title}`}
                    variant="secondary"
                    size="sm"
                    className="engagements-touch-action"
                    isLoading={checkState.resolvingId === check.id}
                    isDisabled={submitting || (!isSelected && atLimit)}
                    onClick={() => onToggleCheck(check)}
                  />
                </HStack>
              </div>
            );
          })}
          {checkState.nextCursor && (
            <Button
              label="Load more checks"
              variant="secondary"
              size="sm"
              isLoading={checkState.loadingMore}
              onClick={onLoadMoreChecks}
            />
          )}
        </VStack>
      )}

      {pickerSource === "findings" && (
        <VStack gap={3} className="engagements-subpanel">
          <Text type="supporting" color="secondary">
            Load reports for a finding to inspect assessed dates against the half-open UTC period.
          </Text>
          {findingState.loading && <Spinner label="Loading external findings" />}
          {findingState.error && <Banner status="error" role="alert" title={findingState.error} />}
          {!findingState.loading && findingState.findings.length === 0 && (
            <Text as="p" color="secondary">No external findings exist in this workspace.</Text>
          )}
          {findingState.findings.map((finding) => {
            const details = findingState.detailsByFinding[finding.id];
            return (
              <div key={finding.id} className="engagements-picker-row">
                <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                  <VStack gap={1}>
                    <Text type="label" weight="semibold">{finding.title}</Text>
                  </VStack>
                  {!details && (
                    <Button
                      label={`Load reports for ${finding.title}`}
                      variant="secondary"
                      size="sm"
                      className="engagements-touch-action"
                      isLoading={findingState.loadingFindingId === finding.id}
                      onClick={() => onLoadFindingReports(finding.id)}
                    />
                  )}
                </HStack>
                {details && (
                  <VStack gap={2} className="engagements-card-surface">
                    {details.reports.length === 0 ? (
                      <Text type="supporting" color="secondary">No reports recorded for this finding.</Text>
                    ) : (
                      details.reports.map((report) => {
                        const selection: AuditSelection = {
                          kind: "report",
                          findingId: finding.id,
                          reportId: report.id,
                        };
                        const checked = selections.some((entry) => selectionMatches(entry, selection));
                        return (
                          <HStack key={report.id} gap={2} justify="between" vAlign="start" wrap="wrap">
                            <CheckboxInput
                              label={`Revision ${report.revisionNumber} · ${formatDate(report.assessedOn)}`}
                              description={`${report.file?.fileName ?? report.documentReference} · ${lifecycleEntry("finding", report.outcome).label}`}
                              value={checked}
                              isDisabled={submitting || (!checked && atLimit)}
                              onChange={(nextChecked) => {
                                if (nextChecked) {
                                  onAddSelection(selection, pinnedSelectionLabel({
                                    ...selection, title: finding.title, revisionNumber: report.revisionNumber,
                                  }));
                                } else onRemoveSelection(selection);
                              }}
                            />
                            <HStack gap={1.5} wrap="wrap" vAlign="center">
                              <LifecycleText kind="finding" state={report.outcome} />
                              {preview.periodValid && (
                                <PeriodAnswerText
                                  answer={answerFor({ kind: "report", findingId: finding.id, reportId: report.id })}
                                  failed={preview.failed}
                                />
                              )}
                            </HStack>
                          </HStack>
                        );
                      })
                    )}
                    {details.nextBeforeRevision !== null && details.nextBeforeRevision !== undefined && (
                      <Button
                        label="Load older reports"
                        variant="ghost"
                        size="sm"
                        isLoading={findingState.loadingFindingId === finding.id}
                        onClick={() => onLoadFindingReports(finding.id, details.nextBeforeRevision ?? undefined)}
                      />
                    )}
                  </VStack>
                )}
              </div>
            );
          })}
          {findingState.nextAfter && (
            <Button
              label="Load more findings"
              variant="secondary"
              size="sm"
              isLoading={findingState.loadingMore}
              onClick={onLoadMoreFindings}
            />
          )}
        </VStack>
      )}

      {pickerSource === "manual" && (
        <VStack gap={3} className="engagements-subpanel">
          <SegmentedControl
            label="Selection kind"
            value={manualKind}
            onChange={(value) => {
              if (value === "check" || value === "report") {
                setManualKind(value);
                setManualError("");
              }
            }}
          >
            <SegmentedControlItem value="check" label="Check revision" />
            <SegmentedControlItem value="report" label="External report" />
          </SegmentedControl>
          {manualKind === "check" ? (
            <>
              <TextInput
                label="Check ID"
                value={manualCheckId}
                onChange={setManualCheckId}
                isDisabled={submitting}
              />
              <TextInput
                label="Evidence revision digest"
                description="Must start with sha256: followed by 64 lowercase hex characters."
                value={manualDigest}
                onChange={setManualDigest}
                autoCapitalize="none"
                hasAutoCorrect={false}
                hasSpellCheck={false}
                isDisabled={submitting}
              />
            </>
          ) : (
            <>
              <TextInput
                label="Finding ID"
                value={manualFindingId}
                onChange={setManualFindingId}
                isDisabled={submitting}
              />
              <TextInput
                label="Report ID"
                value={manualReportId}
                onChange={setManualReportId}
                isDisabled={submitting}
              />
            </>
          )}
          {manualError && <Banner status="error" role="alert" title={manualError} />}
          <Button
            label="Add exact selection"
            variant="secondary"
            className="engagements-touch-action"
            isDisabled={submitting || atLimit}
            onClick={addManualSelection}
          />
        </VStack>
      )}

      {pickerSource === "manual-evidence" && manualEvidencePicker}

      {listedSelectionCount > 0 && (
        <VStack gap={2} className="engagements-card-surface" aria-label="Selected evidence items">
          <Text type="label" weight="semibold">Selected items</Text>
          <List density="compact" hasDividers edge="flush">
            {canonicalSelections.map((selection) => {
              const record = selectionRecord(selection);
              const label = formatSelectionLabel(selection, selectionLabels);
              // A pin typed in by ID has no title to show: it is named by what was typed, shortened with a copy button.
              const typedId = selectionLabels.has(selectionKey(selection)) ? null
                : selection.kind === "check" ? selection.checkId : `${selection.findingId}/${selection.reportId}`;
              return (
                <SelectedRow
                  key={selectionKey(selection)}
                  label={label}
                  detail={typedId === null ? undefined : <Identifier value={typedId} label={selection.kind === "check" ? "check ID" : "report ID"} />}
                  answer={preview.periodValid ? { answer: answerFor(record), refused: refusalFor(record) } : undefined}
                  failed={preview.failed}
                  removeLabel={typedId === null ? `Remove ${label}` : `Remove ${label} ${typedId}`}
                  isDisabled={submitting}
                  onRemove={() => onRemoveSelection(selection)}
                />
              );
            })}
            {manualEvidence.map((item) => {
              const record = manualRecord(item);
              return (
                <SelectedRow
                  key={`manual:${item.selection.controlId}:${item.selection.manualEvidenceId}`}
                  label={item.evidence.title}
                  detail={<Text as="span" type="supporting" color="secondary">Manual evidence · Control {item.selection.controlId}</Text>}
                  answer={preview.periodValid ? { answer: answerFor(record), refused: refusalFor(record) } : undefined}
                  failed={preview.failed}
                  removeLabel={`Remove ${item.evidence.title}`}
                  isDisabled={submitting}
                  onRemove={() => onRemoveManualEvidence(item)}
                />
              );
            })}
            {prowlerEvidence.map((item) => {
              const record = prowlerRecord(item);
              return (
                <SelectedRow
                  key={`prowler:${prowlerSelectionKey(item.selection)}`}
                  label={(
                    <Text weight="semibold" className="engagements-prowler-title">
                      Prowler {item.evidence.scannerVersion} · {item.evidence.checkId}
                    </Text>
                  )}
                  detail={(
                    <VStack gap={1}>
                      <Text type="supporting" color="secondary">
                        Prowler result · Control {item.selection.controlId} · Revision {item.selection.controlRevision} · Result {item.selection.prowlerEvidenceId}
                      </Text>
                      <HStack gap={1.5} wrap="wrap" vAlign="center">
                        <ScannerVerdictText verdict={item.evidence.reportedVerdict} />
                        <ScannerCoverageText coverage={item.evidence.reportedCoverage} />
                        <ImportFreshnessText freshness={item.evidence.freshnessAtImport} />
                      </HStack>
                    </VStack>
                  )}
                  answer={preview.periodValid ? { answer: answerFor(record), refused: refusalFor(record) } : undefined}
                  failed={preview.failed}
                  removeLabel={`Remove Prowler result ${item.selection.prowlerEvidenceId}`}
                  isDisabled={submitting}
                  onRemove={() => onRemoveProwlerEvidence(item)}
                />
              );
            })}
          </List>
        </VStack>
      )}
    </VStack>
  );
}
