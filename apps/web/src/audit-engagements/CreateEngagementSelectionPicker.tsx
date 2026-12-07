import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, useMemo, useState, type ReactNode } from "react";
import type { ApiError, CheckSummary } from "../api";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { formatDate } from "../ui/format";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DateText } from "../ui/DateText";
import { FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { RecordPicker, SelectionTray, type PickerRecord, type TrayItem } from "../ui/pickers/RecordPicker";
import { truncateMiddle } from "../ui/truncate";
import { LifecycleText, lifecycleEntry } from "../ui/status/LifecycleText";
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
import {
  MAX_ENGAGEMENT_SELECTIONS,
  type AuditSelection,
  type CheckCandidateState,
  type FindingCandidateState,
  type PeriodRecord,
  type PinnedProwlerCandidate,
  type RecordPeriod,
  type SelectedManualEvidence,
} from "./types";
import { usePeriodPreview } from "./usePeriodPreview";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";

const RESULT_FILTER: { value: CheckSummary["status"]; label: string }[] = [
  { value: "failed", label: "Failed" },
  { value: "insufficient_evidence", label: "Insufficient evidence" },
  { value: "passed", label: "Passed" },
  { value: "not_applicable", label: "Not applicable" },
];

/** The evidence sources, one at a time: four names side by side do not fit a narrow drawer, and a segmented control never moves between pickers (DESIGN.md 1.7). */
const SOURCE_OPTIONS = [
  { value: "checks", label: "Checks" },
  { value: "findings", label: "External reports" },
  { value: "manual-evidence", label: "Manual evidence" },
  { value: "manual", label: "Manual input" },
];

function isResult(value: string): value is CheckSummary["status"] {
  return RESULT_FILTER.some((option) => option.value === value);
}

/** The server's answer for a chosen record when it needs attention before submitting; nothing when it is in the period. */
function trayWarning(answer: RecordPeriod | undefined, refused: RecordPeriod | undefined, failed: boolean): ReactNode {
  if (refused) {
    return (
      <HStack gap={2} wrap="wrap" vAlign="center" className="engagements-period-line">
        <PeriodAnswerText answer={refused} failed={failed} />
        <RefusedMarker />
      </HStack>
    );
  }
  if (answer?.status === "in_period") return undefined;
  return <PeriodAnswerText answer={answer} failed={failed} />;
}

export function CreateEngagementSelectionPicker({
  periodFrom,
  periodUntil,
  selections,
  canonicalSelections,
  selectionLabels,
  manualEvidence,
  prowlerEvidence,
  selectionCount,
  manualEvidencePicker,
  checkState,
  findingState,
  submitting,
  onSelectChecks,
  onUnselectChecks,
  onSearchChecks,
  onFilterChecks,
  onRetryChecks,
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
  /** Every item the engagement would include, of every kind, as the server counts it against the limit. */
  selectionCount: number;
  manualEvidencePicker: ReactNode;
  checkState: CheckCandidateState;
  findingState: FindingCandidateState;
  submitting: boolean;
  onSelectChecks: (checks: CheckSummary[]) => void;
  onUnselectChecks: (checks: CheckSummary[]) => void;
  onSearchChecks: (search: string) => void;
  onFilterChecks: (results: CheckSummary["status"][]) => void;
  onRetryChecks: () => void;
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
  const narrow = useIsNarrow();
  const [pickerSource, setPickerSource] = useState<"checks" | "findings" | "manual" | "manual-evidence">("checks");
  const [manualKind, setManualKind] = useState<"check" | "report">("check");
  const [manualCheckId, setManualCheckId] = useState("");
  const [manualDigest, setManualDigest] = useState("");
  const [manualFindingId, setManualFindingId] = useState("");
  const [manualReportId, setManualReportId] = useState("");
  const [manualError, setManualError] = useState("");
  const selectedCheckIds = new Set(selections.flatMap((entry) => entry.kind === "check" ? [entry.checkId] : []));
  // A check whose revision is still being read takes its place against the limit from the moment it is ticked.
  const pendingCount = checkState.resolvingIds.filter((id) => !selectedCheckIds.has(id)).length;
  const count = selectionCount + pendingCount;
  const atLimit = count >= MAX_ENGAGEMENT_SELECTIONS;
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
  const checksById = new Map(checkState.checks.map((check) => [check.id, check]));
  const checkRecords: PickerRecord[] = checkState.checks.map((check) => ({
    key: check.id,
    title: check.title,
    kind: "Check",
    reference: checkSubjectText(check) || undefined,
    result: <CheckResultBadge result={check.status} />,
    date: preview.periodValid
      ? <PeriodAnswerText answer={answerFor({ kind: "check", checkId: check.id })} failed={preview.failed} />
      : <DateText value={check.checkedAt} />,
  }));
  const tray = (record: PeriodRecord) => preview.periodValid
    ? trayWarning(answerFor(record), refusalFor(record), preview.failed)
    : undefined;
  const trayItems: TrayItem[] = [
    ...canonicalSelections.map((selection): TrayItem => {
      const record = selectionRecord(selection);
      const label = formatSelectionLabel(selection, selectionLabels);
      // A pin typed in by ID has no title to show: it is named by what was typed, shortened.
      const typedId = selectionLabels.has(selectionKey(selection)) ? null
        : selection.kind === "check" ? selection.checkId : `${selection.findingId}/${selection.reportId}`;
      return {
        key: selectionKey(selection),
        label: typedId === null ? label : `${label} ${truncateMiddle(typedId)}`,
        warning: tray(record),
        isRefused: preview.periodValid && refusalFor(record) !== undefined,
        onRemove: () => onRemoveSelection(selection),
      };
    }),
    ...manualEvidence.map((item): TrayItem => {
      const record = manualRecord(item);
      return {
        key: `manual:${item.selection.controlId}:${item.selection.manualEvidenceId}`,
        label: item.evidence.title,
        warning: tray(record),
        isRefused: preview.periodValid && refusalFor(record) !== undefined,
        onRemove: () => onRemoveManualEvidence(item),
      };
    }),
    ...prowlerEvidence.map((item): TrayItem => {
      const record = prowlerRecord(item);
      return {
        key: `prowler:${prowlerSelectionKey(item.selection)}`,
        // Named as the Prowler picker names it, so two results of one check stay apart.
        label: `Prowler result ${item.selection.prowlerEvidenceId}`,
        detail: (
          <HStack gap={1.5} wrap="wrap" vAlign="center">
            <ScannerVerdictText verdict={item.evidence.reportedVerdict} />
            <ScannerCoverageText coverage={item.evidence.reportedCoverage} />
            <ImportFreshnessText freshness={item.evidence.freshnessAtImport} />
          </HStack>
        ),
        warning: tray(record),
        isRefused: preview.periodValid && refusalFor(record) !== undefined,
        onRemove: () => onRemoveProwlerEvidence(item),
      };
    }),
  ];

  function addManualSelection() {
    setManualError("");
    if (atLimit) {
      setManualError(`At most ${MAX_ENGAGEMENT_SELECTIONS} selections can be included in one engagement.`);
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
    <VStack as="section" gap={3} aria-labelledby="selection-picker-heading">
      <Heading level={3} accessibilityLevel={2} id="selection-picker-heading">
        Pin evidence selections
      </Heading>
      <Selector
        label="Evidence source"
        value={pickerSource}
        options={SOURCE_OPTIONS}
        width="100%"
        onChange={(value) => {
          if (value === "checks" || value === "findings" || value === "manual" || value === "manual-evidence") {
            setPickerSource(value);
          }
        }}
      />

      {preview.failed && <PeriodCheckFailure onRetry={preview.retry} />}

      {pickerSource === "checks" && (
        <VStack gap={3}>
          <Text as="p" type="supporting" color="secondary">
            Selecting a check pins the exact evidence it shows today. GitHub captures use their UTC merge date when checked by the server.
          </Text>
          <RecordPicker
            label="Checks"
            records={checkRecords}
            selectedKeys={selectedCheckIds}
            pendingKeys={new Set(checkState.resolvingIds)}
            count={count}
            limit={MAX_ENGAGEMENT_SELECTIONS}
            onToggle={(record, checked) => {
              const check = checksById.get(record.key);
              if (!check) return;
              if (checked) onSelectChecks([check]);
              else onUnselectChecks([check]);
            }}
            onToggleAll={(rows, checked) => {
              const chosen = rows.flatMap((row) => checksById.get(row.key) ?? []);
              if (checked) onSelectChecks(chosen);
              else onUnselectChecks(chosen);
            }}
            search={checkState.search}
            onSearch={onSearchChecks}
            searchLabel="Search checks"
            searchDescription="Matches the check title, repository or identifier. Press Enter to search."
            filters={[{
              label: "Result",
              options: RESULT_FILTER,
              value: checkState.results,
              onChange: (values) => onFilterChecks(values.filter(isResult)),
            }]}
            loading={checkState.loading}
            error={checkState.error}
            onRetry={onRetryChecks}
            hasMore={checkState.nextCursor !== null}
            loadingMore={checkState.loadingMore}
            onLoadMore={onLoadMoreChecks}
            isDisabled={submitting}
            emptyText="No workspace checks are available."
            noMatchText="No checks match this search."
          />
        </VStack>
      )}

      {pickerSource === "findings" && (
        <VStack gap={3}>
          <Text as="p" type="supporting" color="secondary">
            Load reports for a finding to inspect assessed dates against the half-open UTC period.
          </Text>
          {findingState.loading && <Spinner label="Loading external findings" />}
          {findingState.error && <Banner status="error" role="alert" title={findingState.error} />}
          {!findingState.loading && findingState.findings.length === 0 && (
            <Text as="p" color="secondary">No external findings exist in this workspace.</Text>
          )}
          {findingState.findings.map((finding, index) => {
            const details = findingState.detailsByFinding[finding.id];
            return (
              <Fragment key={finding.id}>
                {index > 0 && <Divider />}
                <div className="engagements-picker-row">
                  <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                    <VStack gap={1}>
                      <Text weight="semibold">{finding.title}</Text>
                    </VStack>
                    {!details && (
                      <Button
                        label={`Load reports for ${finding.title}`}
                        variant="secondary"
                        size="sm"
                        className="engagements-wrap-action"
                        width={narrow ? "100%" : undefined}
                        isLoading={findingState.loadingFindingId === finding.id}
                        onClick={() => onLoadFindingReports(finding.id)}
                      />
                    )}
                  </HStack>
                  {details && (
                    <VStack gap={2}>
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
                        <VStack hAlign={narrow ? "stretch" : "start"}>
                          <Button
                            label="Load older reports"
                            variant="ghost"
                            size="sm"
                            width={narrow ? "100%" : undefined}
                            isLoading={findingState.loadingFindingId === finding.id}
                            onClick={() => onLoadFindingReports(finding.id, details.nextBeforeRevision ?? undefined)}
                          />
                        </VStack>
                      )}
                    </VStack>
                  )}
                </div>
              </Fragment>
            );
          })}
          {findingState.nextAfter && (
            <VStack hAlign={narrow ? "stretch" : "start"}>
              <Button
                label="Load more findings"
                variant="secondary"
                size="sm"
                width={narrow ? "100%" : undefined}
                isLoading={findingState.loadingMore}
                onClick={onLoadMoreFindings}
              />
            </VStack>
          )}
        </VStack>
      )}

      {pickerSource === "manual" && (
        <VStack gap={3}>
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
          <VStack hAlign={narrow ? "stretch" : "start"}>
            <Button
              label="Add exact selection"
              variant="secondary"
              width={narrow ? "100%" : undefined}
              isDisabled={submitting || atLimit}
              onClick={addManualSelection}
            />
          </VStack>
        </VStack>
      )}

      {pickerSource === "manual-evidence" && manualEvidencePicker}

      <FormDrawerFooterContent>
        <SelectionTray items={trayItems} count={selectionCount} limit={MAX_ENGAGEMENT_SELECTIONS} isDisabled={submitting} />
      </FormDrawerFooterContent>
    </VStack>
  );
}
