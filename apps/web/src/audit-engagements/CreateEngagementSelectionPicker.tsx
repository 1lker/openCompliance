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
import { useState, type ReactNode } from "react";
import type { Check } from "../api";
import { CheckResult } from "../WorkspaceOverview";
import {
  PeriodCoverageBadge,
  ProwlerCoverageBadge,
  ProwlerFreshnessBadge,
  ProwlerVerdictBadge,
  REPORT_OUTCOMES,
  ReportOutcomeBadge,
} from "./EngagementBadges";
import {
  formatSelectionLabel,
  isValidSha256,
  prowlerObservedUtcDate,
  prowlerSelectionKey,
  selectionKey,
  selectionMatches,
} from "./helpers";
import type {
  AuditSelection,
  CheckCandidateState,
  FindingCandidateState,
  PinnedProwlerCandidate,
  SelectedManualEvidence,
} from "./types";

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
            const checkedDate = check.checkedAt.slice(0, 10);
            const resolvedDigest = checkState.digests[check.id];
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
                      <PeriodCoverageBadge
                        date={checkedDate}
                        periodFrom={periodFrom}
                        periodUntil={periodUntil}
                      />
                    </HStack>
                    <Text type="supporting" color="secondary">
                      Checked UTC date: <time dateTime={check.checkedAt}>{checkedDate}</time>
                    </Text>
                    {resolvedDigest && (
                      <Code color="secondary" className="engagements-code">
                        <bdi>{resolvedDigest}</bdi>
                      </Code>
                    )}
                  </VStack>
                  <Button
                    label={isSelected ? `Remove ${check.title}` : `Select ${check.title}`}
                    variant={isSelected ? "secondary" : "primary"}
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
                              <PeriodCoverageBadge
                                date={report.assessedOn}
                                periodFrom={periodFrom}
                                periodUntil={periodUntil}
                              />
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
              return (
                <ListItem
                  key={key}
                  label={formatSelectionLabel(selection)}
                  description={
                    <Code color="secondary" className="engagements-code">
                      <bdi>
                        {selection.kind === "check"
                          ? selection.evidenceRevisionDigest
                          : `${selection.findingId}/${selection.reportId}`}
                      </bdi>
                    </Code>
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
            {manualEvidence.map((item) => (
              <ListItem
                key={`manual:${item.selection.controlId}:${item.selection.manualEvidenceId}`}
                label={item.evidence.title}
                description={<Text as="span" type="supporting" color="secondary">Manual evidence · Control {item.selection.controlId}</Text>}
                endContent={<Button label={`Remove ${item.evidence.title}`} variant="ghost" size="sm"
                  isDisabled={submitting} onClick={() => onRemoveManualEvidence(item)} />}
              />
            ))}
            {prowlerEvidence.map((item) => (
              <ListItem
                key={`prowler:${prowlerSelectionKey(item.selection)}`}
                align="start"
                label={
                  <Text weight="semibold" className="engagements-prowler-title">
                    Prowler {item.evidence.scannerVersion} · {item.evidence.checkId}
                  </Text>
                }
                description={
                  <VStack gap={1}>
                    <Text type="supporting" color="secondary">
                      Prowler result · Control {item.selection.controlId} · Revision {item.selection.controlRevision} · Result {item.selection.prowlerEvidenceId}
                    </Text>
                    <HStack gap={1.5} wrap="wrap" vAlign="center">
                      <ProwlerVerdictBadge verdict={item.evidence.reportedVerdict} />
                      <ProwlerCoverageBadge coverage={item.evidence.reportedCoverage} />
                      <ProwlerFreshnessBadge freshness={item.evidence.freshnessAtImport} />
                      <PeriodCoverageBadge
                        date={prowlerObservedUtcDate(item.evidence.observedAt)}
                        periodFrom={periodFrom}
                        periodUntil={periodUntil}
                      />
                    </HStack>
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
            ))}
          </List>
        </VStack>
      )}
    </VStack>
  );
}
