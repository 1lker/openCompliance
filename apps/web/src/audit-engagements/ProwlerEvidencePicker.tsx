import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { ProwlerEvidence } from "../controls/prowlerEvidenceTransport";
import { CheckTimestamp } from "../WorkspaceOverview";
import { LifecycleText } from "../ui/status/LifecycleText";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";
import { PeriodAnswerText, PeriodCheckFailure, reviewBlockedReason } from "./EngagementStates";
import { prowlerRecordKey } from "./helpers";
import ProwlerEvidenceMetadata from "./ProwlerEvidenceMetadata";
import type { PeriodRecord, PinnedProwlerCandidate } from "./types";
import { usePeriodPreview } from "./usePeriodPreview";
import { useProwlerEvidenceCandidates } from "./useProwlerEvidenceCandidates";

type PickerProps = {
  access: WorkspaceAccess;
  periodFrom: string;
  periodUntil: string;
  selected: readonly PinnedProwlerCandidate[];
  atLimit: boolean;
  disabled: boolean;
  onPin: (item: PinnedProwlerCandidate) => void;
  onRemove: (item: PinnedProwlerCandidate) => void;
  onAuthFailure: (failure?: ApiError) => void;
};

function periodRecord(controlId: string, item: ProwlerEvidence): PeriodRecord {
  return {
    kind: "prowler",
    controlId,
    controlRevision: item.controlRevision,
    prowlerEvidenceId: item.id,
  };
}

type InspectedCandidate = {
  controlId: string;
  controlTitle: string;
  evidence: ProwlerEvidence;
};

export function ProwlerEvidenceChoices({
  access,
  periodFrom,
  periodUntil,
  selected,
  atLimit,
  disabled,
  onPin,
  onRemove,
  onAuthFailure,
}: PickerProps) {
  const { controlsState, recordsState, loadControls, loadRecords } = useProwlerEvidenceCandidates(
    access,
    onAuthFailure,
  );
  const [inspect, setInspect] = useState<InspectedCandidate>();
  const [announcement, setAnnouncement] = useState("");
  const confirmHeadingRef = useRef<HTMLHeadingElement>(null);
  const resultsHeadingRef = useRef<HTMLHeadingElement>(null);
  const previousInspectKey = useRef<string | undefined>(undefined);

  const readyRecords = recordsState.kind === "ready" ? recordsState : undefined;
  const periodRecords = useMemo<PeriodRecord[]>(
    () => readyRecords
      ? readyRecords.page.evidence.map((item) => periodRecord(readyRecords.control.id, item))
      : [],
    [readyRecords],
  );
  const preview = usePeriodPreview({ periodFrom, periodUntil, records: periodRecords, onAuthFailure });
  const periodValid = preview.periodValid;
  const answerOf = (controlId: string, item: ProwlerEvidence) =>
    periodValid ? preview.answerFor(periodRecord(controlId, item)) : undefined;
  const activeControl = recordsState.kind === "idle" ? undefined : recordsState.control;

  const activeInspect =
    inspect
    && recordsState.kind === "ready"
    && recordsState.control.id === inspect.controlId
    && recordsState.page.evidence.some(
      (item) => item.id === inspect.evidence.id && item.controlRevision === inspect.evidence.controlRevision,
    )
      ? inspect
      : undefined;

  const activeInspectKey = activeInspect
    ? `${activeInspect.controlId}:${activeInspect.evidence.controlRevision}:${activeInspect.evidence.id}`
    : undefined;

  useLayoutEffect(() => {
    if (activeInspectKey && activeInspectKey !== previousInspectKey.current) {
      confirmHeadingRef.current?.focus();
    } else if (!activeInspectKey && previousInspectKey.current) {
      resultsHeadingRef.current?.focus();
    }
    previousInspectKey.current = activeInspectKey;
  }, [activeInspectKey]);

  function findPinned(controlId: string, prowlerEvidenceId: string): PinnedProwlerCandidate | undefined {
    const key = prowlerRecordKey(controlId, prowlerEvidenceId);
    return selected.find(
      ({ selection }) => prowlerRecordKey(selection.controlId, selection.prowlerEvidenceId) === key,
    );
  }

  function canPinCandidate(controlId: string, item: ProwlerEvidence): boolean {
    return (
      !disabled
      && !atLimit
      && answerOf(controlId, item)?.status === "in_period"
      && !findPinned(controlId, item.id)
    );
  }

  const loadedRecords = readyRecords?.page.evidence ?? [];
  const loadedAnswers = readyRecords ? loadedRecords.map((item) => answerOf(readyRecords.control.id, item)) : [];
  const noneInPeriod = loadedAnswers.length > 0
    && loadedAnswers.every((answer) => answer !== undefined && answer.status !== "in_period");
  const activeAnswer = activeInspect ? answerOf(activeInspect.controlId, activeInspect.evidence) : undefined;

  return (
    <VStack
      as="section"
      aria-label="Prowler scanner results choices"
      gap={3}
      className="engagements-subpanel"
    >
      {controlsState.kind === "demo_workspace" && (
        <Banner
          status="warning"
          role="status"
          title="Prowler scanner results are unavailable in the demo workspace."
        />
      )}

      {controlsState.kind === "loading" && <Spinner label="Loading controls" />}

      {controlsState.kind === "error" && (
        <Banner
          status="error"
          role="alert"
          title={controlsState.message}
          endContent={
            <Button
              type="button"
              label="Retry loading controls"
              variant="secondary"
              isDisabled={disabled}
              onClick={() => void loadControls(null)}
            />
          }
        />
      )}

      {controlsState.kind === "ready" && (
        <>
          {!periodValid && (
            <Banner
              status="warning"
              role="status"
              title="Set a valid UTC observation period before pinning Prowler results."
              description="Enter a period start before the exclusive period end to evaluate observed UTC dates."
            />
          )}

          {preview.failed && <PeriodCheckFailure onRetry={preview.retry} />}

          {atLimit && (
            <Banner
              status="warning"
              role="status"
              title="Selection limit reached (50 / 50)."
              description="Remove an existing selection before pinning another Prowler result."
            />
          )}

          <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
            <Text type="label" weight="semibold">Workspace controls</Text>
            <Button
              type="button"
              label="Reload controls"
              variant="ghost"
              size="sm"
              className="engagements-touch-action"
              isDisabled={disabled || controlsState.pagingStatus === "loading"}
              onClick={() => {
                setAnnouncement("");
                void loadControls(null);
              }}
            />
          </HStack>

          {controlsState.page.controls.length === 0 && (
            <Text as="p" color="secondary">No controls are available in this workspace.</Text>
          )}

          {controlsState.page.controls.map((control) => (
            <VStack key={control.id} gap={2} className="engagements-picker-row">
              <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
                <VStack gap={0.5}>
                  <Text weight="semibold" className="engagements-prowler-title">
                    {control.title}
                  </Text>
                  <HStack gap={2} wrap="wrap" vAlign="center">
                    <Code color="secondary" className="engagements-code">
                      <bdi>Control {control.id}</bdi>
                    </Code>
                    <Text type="supporting" color="secondary" hasTabularNumbers>
                      Current revision {control.revision}
                    </Text>
                  </HStack>
                </VStack>
                <Button
                  type="button"
                  label={`Browse Prowler results for ${control.title}`}
                  variant="secondary"
                  size="sm"
                  className="engagements-wrap-action"
                  aria-current={activeControl?.id === control.id ? "true" : undefined}
                  isDisabled={disabled}
                  onClick={() => {
                    setInspect(undefined);
                    setAnnouncement("");
                    void loadRecords(control, null);
                  }}
                />
              </HStack>
            </VStack>
          ))}

          {controlsState.pagingStatus === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Could not load older controls."
              endContent={
                <Button
                  type="button"
                  label="Retry loading older controls"
                  variant="secondary"
                  isDisabled={disabled}
                  onClick={() => void loadControls(controlsState.page.nextBefore)}
                />
              }
            />
          )}

          {controlsState.page.nextBefore && controlsState.pagingStatus !== "error" && (
            <VStack hAlign="start">
              <Button
                type="button"
                label="Load older controls"
                variant="secondary"
                size="sm"
                className="engagements-touch-action"
                isLoading={controlsState.pagingStatus === "loading"}
                isDisabled={disabled}
                onClick={() => void loadControls(controlsState.page.nextBefore)}
              />
            </VStack>
          )}
        </>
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
            <HStack gap={2} wrap="wrap">
              <Button
                type="button"
                label="Retry loading Prowler results"
                variant="secondary"
                isDisabled={disabled}
                onClick={() => {
                  setInspect(undefined);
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
            </HStack>
          }
        />
      )}

      {recordsState.kind === "ready" && (
        <VStack gap={3}>
          <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
            <Heading level={4} ref={resultsHeadingRef} tabIndex={-1}>
              Retained Prowler results for {recordsState.control.title}
            </Heading>
            <Button
              type="button"
              label="Reload Prowler results"
              variant="ghost"
              size="sm"
              className="engagements-touch-action"
              isDisabled={disabled || recordsState.pagingStatus === "loading"}
              onClick={() => {
                setInspect(undefined);
                setAnnouncement("");
                void loadRecords(recordsState.control, null);
              }}
            />
          </HStack>

          {loadedRecords.length === 0 ? (
            <Text as="p" color="secondary">
              No Prowler scanner results have been attached to this control.
            </Text>
          ) : (
            <>
              {noneInPeriod && (
                <Text as="p" type="supporting" color="secondary">
                  None of the loaded Prowler results for this control fall within the selected UTC period.
                </Text>
              )}

              {loadedRecords.map((item) => {
                const pinnedItem = findPinned(recordsState.control.id, item.id);
                const revisionTag =
                  item.controlRevision === recordsState.control.revision
                    ? "current revision"
                    : item.controlRevision < recordsState.control.revision
                      ? "earlier revision"
                      : "newer revision";
                return (
                  <VStack key={item.id} gap={2} className="engagements-picker-row">
                    <HStack gap={2} wrap="wrap" justify="between" vAlign="start">
                      <VStack gap={1.5}>
                        <Text weight="semibold" className="engagements-prowler-title">
                          Prowler {item.scannerVersion} · {item.checkId}
                        </Text>
                        <HStack gap={2} wrap="wrap" vAlign="center">
                          <Code color="secondary" className="engagements-code">
                            <bdi>Control {recordsState.control.id}</bdi>
                          </Code>
                          <Text type="supporting" color="secondary" hasTabularNumbers>
                            Revision {item.controlRevision} ({revisionTag})
                          </Text>
                          <Code color="secondary" className="engagements-code">
                            <bdi>Result {item.id}</bdi>
                          </Code>
                        </HStack>
                        <HStack gap={2} wrap="wrap" vAlign="center">
                          <ScannerVerdictText verdict={item.reportedVerdict} />
                          <ScannerCoverageText coverage={item.reportedCoverage} />
                          <ImportFreshnessText freshness={item.freshnessAtImport} />
                          {periodValid && <PeriodAnswerText answer={answerOf(recordsState.control.id, item)} failed={preview.failed} />}
                          {pinnedItem && <LifecycleText kind="pin" state="pinned" />}
                        </HStack>
                        <Text type="supporting" color="secondary">
                          Observed <CheckTimestamp value={item.observedAt} />
                        </Text>
                      </VStack>

                      {pinnedItem ? (
                        <Button
                          type="button"
                          label={`Unpin Prowler result ${item.id}`}
                          variant="ghost"
                          size="sm"
                          className="engagements-touch-action"
                          isDisabled={disabled}
                          onClick={() => {
                            onRemove(pinnedItem);
                            setAnnouncement(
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
                          className="engagements-touch-action"
                          aria-current={
                            activeInspect?.evidence.id === item.id
                            && activeInspect.controlId === recordsState.control.id
                              ? "true"
                              : undefined
                          }
                          isDisabled={!canPinCandidate(recordsState.control.id, item)}
                          tooltip={periodValid && !disabled && !atLimit
                            ? reviewBlockedReason(answerOf(recordsState.control.id, item), preview.failed)
                            : undefined}
                          onClick={() =>
                            setInspect({
                              controlId: recordsState.control.id,
                              controlTitle: recordsState.control.title,
                              evidence: item,
                            })
                          }
                        />
                      )}
                    </HStack>
                  </VStack>
                );
              })}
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
                  label="Retry loading older Prowler results"
                  variant="secondary"
                  isDisabled={disabled}
                  onClick={() => void loadRecords(recordsState.control, recordsState.page.nextBefore)}
                />
              }
            />
          )}

          {recordsState.page.nextBefore && recordsState.pagingStatus !== "error" && (
            <VStack hAlign="start">
              <Button
                type="button"
                label="Load older Prowler results"
                variant="secondary"
                size="sm"
                className="engagements-touch-action"
                isLoading={recordsState.pagingStatus === "loading"}
                isDisabled={disabled}
                onClick={() => void loadRecords(recordsState.control, recordsState.page.nextBefore)}
              />
            </VStack>
          )}
        </VStack>
      )}

      {activeInspect && (
        <VStack
          as="section"
          aria-labelledby="pin-prowler-evidence-heading"
          gap={3}
          className="engagements-card-surface"
        >
          <Heading level={4} id="pin-prowler-evidence-heading" ref={confirmHeadingRef} tabIndex={-1}>
            Confirm Prowler scanner result
          </Heading>
          <ProwlerEvidenceMetadata
            controlId={activeInspect.controlId}
            controlTitle={activeInspect.controlTitle}
            evidence={activeInspect.evidence}
            periodAnswer={periodValid ? activeAnswer ?? null : undefined}
            periodFailed={preview.failed}
            showDisclaimer
          />
          {activeAnswer?.status === "outside_period" && (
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
          <HStack gap={2} wrap="wrap">
            <Button
              type="button"
              label="Pin Prowler result"
              variant="primary"
              className="engagements-touch-action"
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
                setAnnouncement(
                  `Pinned Prowler result ${activeInspect.evidence.id} for control ${activeInspect.controlId} (revision ${activeInspect.evidence.controlRevision}).`,
                );
                setInspect(undefined);
              }}
            />
            <Button
              type="button"
              label="Cancel review"
              variant="ghost"
              className="engagements-touch-action"
              isDisabled={disabled}
              onClick={() => setInspect(undefined)}
            />
          </HStack>
        </VStack>
      )}

      {announcement && (
        <Text as="p" role="status" type="supporting">
          {announcement}
        </Text>
      )}
    </VStack>
  );
}

export default function CreateEngagementProwler(props: PickerProps) {
  const [open, setOpen] = useState(false);

  return (
    <VStack as="section" aria-labelledby="create-engagement-prowler-heading" gap={2}>
      <Heading level={3} id="create-engagement-prowler-heading">
        Prowler scanner results{props.selected.length > 0 ? ` (${props.selected.length} selected)` : ""}
      </Heading>
      <Text as="p" type="supporting" color="secondary">
        Pin retained Prowler scanner results by exact control revision. Observed UTC dates must fall within the engagement period. Scanner verdicts, coverage, and freshness remain separate from control readiness and reviewer disposition.
      </Text>
      <VStack hAlign="start">
        <Button
          type="button"
          label={open ? "Hide Prowler results" : "Choose Prowler results"}
          variant="secondary"
          className="engagements-touch-action"
          aria-expanded={open}
          aria-controls={open ? "create-engagement-prowler-picker" : undefined}
          isDisabled={props.disabled}
          onClick={() => setOpen((current) => !current)}
        />
      </VStack>
      {open && (
        <VStack id="create-engagement-prowler-picker">
          <ProwlerEvidenceChoices {...props} />
        </VStack>
      )}
    </VStack>
  );
}
