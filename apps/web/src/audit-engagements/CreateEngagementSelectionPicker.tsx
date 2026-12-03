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
import type { ApiError, Check } from "../api";
import { CheckResult } from "../WorkspaceOverview";
import { DigestCell } from "./DigestCell";
import {
  PeriodAnswerBadge,
  ProwlerCoverageBadge,
  ProwlerFreshnessBadge,
  ProwlerVerdictBadge,
  REPORT_OUTCOMES,
  RefusedBadge,
  ReportOutcomeBadge,
} from "./EngagementBadges";
import {
  formatSelectionLabel,
  isValidSha256,
  periodKey,
  prowlerSelectionKey,
  selectionKey,
  selectionMatches,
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

function selectionRecord(selection: AuditSelection): PeriodRecord {
  return selection.kind === "check"
    ? { kind: "check", checkId: selection.checkId, evidenceRevisionDigest: selection.evidenceRevisionDigest }
    : { kind: "report", findingId: selection.findingId, reportId: selection.reportId };
}

function manualRecord({ selection }: SelectedManualEvidence): PeriodRecord {
  return { kind: "manual_evidence", controlId: selection.controlId, manualEvidenceId: selection.manualEvidenceId };
}

function prowlerRecord({ selection }: PinnedProwlerCandidate): PeriodRecord {
  return {
    kind: "prowler",
    controlId: selection.controlId,
    controlRevision: selection.controlRevision,
    prowlerEvidenceId: selection.prowlerEvidenceId,
  };
}

/** Period answer and refusal marker shown on a row, with the server's wording of both. */
function RowPeriod({ answer, refused }: { answer?: RecordPeriod; refused?: RecordPeriod }) {
  return (
    <HStack gap={2} wrap="wrap" vAlign="center" className="engagements-period-line">
      <PeriodAnswerBadge answer={refused ?? answer} />
      {refused && <RefusedBadge />}
    </HStack>
  );
}

export function CreateEngagementSelectionPicker({
  periodFrom,
  periodUntil,
  selections,
  canonicalSelections,
  manualEvidence,
  prowlerEvidence,
  statementSelected,
  windowSelected,
  manualEvidencePicker,
  checkState,
  findingState,
  submitting,
  onToggleCheck,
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
  manualEvidence: SelectedManualEvidence[];
  prowlerEvidence: readonly PinnedProwlerCandidate[];
  statementSelected: boolean;
  windowSelected: boolean;
  manualEvidencePicker: ReactNode;
  checkState: CheckCandidateState;
  findingState: FindingCandidateState;
  submitting: boolean;
  onToggleCheck: (check: Check) => void;
  onLoadFindingReports: (findingId: string, beforeRevision?: number) => void;
  onLoadMoreFindings: () => void;
  onAddSelection: (selection: AuditSelection) => void;
  onRemoveSelection: (selection: AuditSelection) => void;
  onRemoveManualEvidence: (item: SelectedManualEvidence) => void;
  onRemoveProwlerEvidence: (item: PinnedProwlerCandidate) => void;
  refusals: ReadonlyMap<string, RecordPeriod>;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [pickerSource, setPickerSource] = useState<"checks" | "findings" | "manual" | "manual-evidence">("checks");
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

      {pickerSource === "checks" && (
        <VStack gap={3} className="engagements-subpanel">
          <Text type="supporting" color="secondary">
            Selecting a check resolves its exact revision digest from check review. GitHub captures use their UTC merge date when checked by the server.
          </Text>
          {checkState.loading && <Spinner label="Loading workspace checks" />}
          {checkState.error && <Banner status="error" role="alert" title={checkState.error} />}
          {!checkState.loading && checkState.checks.length === 0 && (
            <Text as="p" color="secondary">No workspace checks are available.</Text>
          )}
          {checkState.checks.map((check) => {
            const isSelected = selections.some(
              (entry) => entry.kind === "check" && entry.checkId === check.id,
            );
            const answer = answerFor({ kind: "check", checkId: check.id });
            const resolvedDigest = checkState.digests[check.id]
              ?? (answer?.record.kind === "check" ? answer.record.evidenceRevisionDigest : undefined);
            return (
              <div key={check.id} className="engagements-picker-row">
                <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                  <VStack gap={1}>
                    <Text type="label" weight="semibold">{check.title}</Text>
                    <HStack gap={2} wrap="wrap" vAlign="center">
                      <Code color="secondary" className="engagements-code">
                        <bdi>{check.id}</bdi>
                      </Code>
                      <CheckResult status={check.status} />
                      {preview.periodValid && <PeriodAnswerBadge answer={answer} />}
                    </HStack>
                    {resolvedDigest && <DigestCell value={resolvedDigest} label={`digest of ${check.title}`} />}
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
                    <Code color="secondary" className="engagements-code">
                      <bdi>{finding.id}</bdi>
                    </Code>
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
                              label={`Revision ${report.revisionNumber} · ${report.assessedOn}`}
                              description={`${report.documentReference} · ${REPORT_OUTCOMES[report.outcome].label}`}
                              value={checked}
                              isDisabled={submitting || (!checked && atLimit)}
                              onChange={(nextChecked) => {
                                if (nextChecked) onAddSelection(selection);
                                else onRemoveSelection(selection);
                              }}
                            />
                            <HStack gap={1.5} wrap="wrap" vAlign="center">
                              <ReportOutcomeBadge outcome={report.outcome} />
                              {preview.periodValid && (
                                <PeriodAnswerBadge
                                  answer={answerFor({ kind: "report", findingId: finding.id, reportId: report.id })}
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
          {manualError && <Text as="p" role="alert">{manualError}</Text>}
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
              const key = selectionKey(selection);
              const record = selectionRecord(selection);
              const refused = refusalFor(record);
              return (
                <ListItem
                  key={key}
                  label={formatSelectionLabel(selection)}
                  description={
                    <VStack
                      gap={1}
                      className={refused ? "engagements-row-refused" : undefined}
                      tabIndex={refused ? -1 : undefined}
                      data-refused-row={refused ? "" : undefined}
                    >
                      {selection.kind === "check" ? (
                        <DigestCell value={selection.evidenceRevisionDigest} />
                      ) : (
                        <Code color="secondary" className="engagements-code">
                          <bdi>{`${selection.findingId}/${selection.reportId}`}</bdi>
                        </Code>
                      )}
                      {preview.periodValid && <RowPeriod answer={answerFor(record)} refused={refused} />}
                    </VStack>
                  }
                  endContent={
                    <Button
                      label={`Remove ${formatSelectionLabel(selection)}`}
                      variant="ghost"
                      size="sm"
                      isDisabled={submitting}
                      onClick={() => onRemoveSelection(selection)}
                    />
                  }
                />
              );
            })}
            {manualEvidence.map((item) => {
              const record = manualRecord(item);
              const refused = refusalFor(record);
              return (
              <ListItem
                key={`manual:${item.selection.controlId}:${item.selection.manualEvidenceId}`}
                label={item.evidence.title}
                description={(
                  <VStack
                    gap={1}
                    className={refused ? "engagements-row-refused" : undefined}
                    tabIndex={refused ? -1 : undefined}
                    data-refused-row={refused ? "" : undefined}
                  >
                    <Text as="span" type="supporting" color="secondary">Manual evidence · Control {item.selection.controlId}</Text>
                    {preview.periodValid && <RowPeriod answer={answerFor(record)} refused={refused} />}
                  </VStack>
                )}
                endContent={<Button label={`Remove ${item.evidence.title}`} variant="ghost" size="sm"
                  isDisabled={submitting} onClick={() => onRemoveManualEvidence(item)} />}
              />
              );
            })}
            {prowlerEvidence.map((item) => {
              const record = prowlerRecord(item);
              const refused = refusalFor(record);
              return (
                <ListItem
                  key={`prowler:${prowlerSelectionKey(item.selection)}`}
                  align="start"
                  label={
                    <Text weight="semibold" className="engagements-prowler-title">
                      Prowler {item.evidence.scannerVersion} · {item.evidence.checkId}
                    </Text>
                  }
                  description={
                    <VStack
                      gap={1}
                      className={refused ? "engagements-row-refused" : undefined}
                      tabIndex={refused ? -1 : undefined}
                      data-refused-row={refused ? "" : undefined}
                    >
                      <Text type="supporting" color="secondary">
                        Prowler result · Control {item.selection.controlId} · Revision {item.selection.controlRevision} · Result {item.selection.prowlerEvidenceId}
                      </Text>
                      <HStack gap={1.5} wrap="wrap" vAlign="center">
                        <ProwlerVerdictBadge verdict={item.evidence.reportedVerdict} />
                        <ProwlerCoverageBadge coverage={item.evidence.reportedCoverage} />
                        <ProwlerFreshnessBadge freshness={item.evidence.freshnessAtImport} />
                      </HStack>
                      {preview.periodValid && <RowPeriod answer={answerFor(record)} refused={refused} />}
                    </VStack>
                  }
                  endContent={
                    <Button
                      type="button"
                      label={`Remove Prowler result ${item.selection.prowlerEvidenceId}`}
                      variant="ghost"
                      size="sm"
                      isDisabled={submitting}
                      onClick={() => onRemoveProwlerEvidence(item)}
                    />
                  }
                />
              );
            })}
          </List>
        </VStack>
      )}
    </VStack>
  );
}
