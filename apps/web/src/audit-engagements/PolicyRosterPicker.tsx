import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { listPolicies, type Policy } from "../policies/transport";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, DividerRows, InlineFacts, InlineRow, MachineText, Rows, TightStack } from "../ui/layout";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { truncateMiddle } from "../ui/truncate";
import { dayBefore, useAsOfDate } from "./assurance";
import { PeriodAnswerText } from "./EngagementStates";
import {
  isValidIsoDate,
  periodKey,
  policyRosterRecord,
  policyRosterSelectionKey,
  policyVersionRecord,
  policyVersionSelectionKey,
} from "./helpers";
import { fetchPolicyRosterPreview, fetchPolicyTimeline } from "./transport";
import type {
  PolicyRosterCounts,
  PolicyRosterResponse,
  PolicyTimelineVersion,
  RecordPeriod,
} from "./types";

function asDate(value: string): ISODateString | undefined {
  return isValidIsoDate(value) ? (value as ISODateString) : undefined;
}

function appendPage<T extends { id: string }>(current: T[] | undefined, page: T[], before: string | null): T[] {
  if (!before || !current) return page;
  return [...current, ...page.filter((item) => !current.some(({ id }) => id === item.id))];
}

function todayUtcIso(): string {
  return new Date().toISOString().slice(0, 10);
}

function defaultRosterDate({
  asOfDate,
  periodFrom,
  periodUntil,
  effectiveFrom,
  supersededOn,
}: {
  asOfDate?: string;
  periodFrom: string;
  periodUntil: string;
  effectiveFrom: string;
  supersededOn: string | null;
}): string {
  const todayUtc = todayUtcIso();
  if (asOfDate && isValidIsoDate(asOfDate)) {
    const cappedAsOf = asOfDate < todayUtc ? asOfDate : todayUtc;
    return cappedAsOf >= effectiveFrom ? cappedAsOf : effectiveFrom;
  }
  if (!isValidIsoDate(periodFrom) || !isValidIsoDate(periodUntil) || periodFrom >= periodUntil) {
    return effectiveFrom;
  }
  const inclusiveEnd = dayBefore(periodUntil);
  const cappedEnd = inclusiveEnd < todayUtc ? inclusiveEnd : todayUtc;
  const versionEnd = supersededOn ? dayBefore(supersededOn) : cappedEnd;
  const upper = versionEnd < cappedEnd ? versionEnd : cappedEnd;
  const lower = effectiveFrom > periodFrom ? effectiveFrom : periodFrom;
  return upper >= lower ? upper : lower;
}

function versionOutsideWindowDate(
  item: Pick<SelectedPolicyVersionPin, "effectiveFrom" | "supersededOn">,
  { asOfDate, periodFrom, periodUntil }: { asOfDate?: string; periodFrom: string; periodUntil: string },
): { date: string; prefix: string } | null {
  if (asOfDate && isValidIsoDate(asOfDate)) {
    if (item.effectiveFrom > asOfDate) return { date: item.effectiveFrom, prefix: "In force from" };
    if (item.supersededOn !== null && item.supersededOn <= asOfDate) {
      return { date: item.supersededOn, prefix: "Superseded" };
    }
    return null;
  }
  if (isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil) {
    if (item.effectiveFrom >= periodUntil) return { date: item.effectiveFrom, prefix: "In force from" };
    if (item.supersededOn !== null && item.supersededOn <= periodFrom) {
      return { date: item.supersededOn, prefix: "Superseded" };
    }
    return null;
  }
  return null;
}

function isRosterOutsideWindow(
  item: Pick<SelectedPolicyRosterPin, "asOfOn">,
  { asOfDate, periodFrom, periodUntil }: { asOfDate?: string; periodFrom: string; periodUntil: string },
): boolean {
  if (asOfDate && isValidIsoDate(asOfDate)) {
    return item.asOfOn > asOfDate;
  }
  if (isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil) {
    return item.asOfOn < periodFrom || item.asOfOn >= periodUntil;
  }
  return false;
}

export type SelectedPolicyVersionPin = {
  policyId: string;
  policyTitle: string;
  revision: number;
  effectiveFrom: string;
  supersededOn: string | null;
  revisionDigest: string;
};

export type SelectedPolicyRosterPin = {
  policyId: string;
  policyTitle: string;
  revision: number;
  asOfOn: string;
  roundId?: string | null;
  roundNumber?: number | null;
  counts: PolicyRosterCounts;
  rosterDigest: string;
};

export type HeldPolicyVersion = { policyId: string; revision: number };
export type HeldPolicyRoster = {
  policyId: string;
  revision: number;
  asOfOn: string;
  roundId?: string | null;
  roundNumber?: number | null;
};

/**
 * Selects frozen published policy versions (`policyVersionSelections`) and frozen dated
 * acknowledgement rosters (`policyRosterSelections`) for an audit engagement.
 */
export default function PolicyRosterPicker({
  access,
  periodFrom,
  periodUntil,
  availablePolicies,
  selectedVersions,
  selectedRosters,
  heldVersions = [],
  heldRosters = [],
  remainingCapacity,
  atLimit,
  disabled,
  inDrawer = true,
  refusals,
  onSelectVersion,
  onSelectVersions,
  onRemoveVersion,
  onSelectRoster,
  onRemoveRoster,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  periodFrom: string;
  periodUntil: string;
  /** Published policies already loaded by the parent form; when omitted, loaded lazily on Browse. */
  availablePolicies?: readonly Policy[];
  selectedVersions: readonly SelectedPolicyVersionPin[];
  selectedRosters: readonly SelectedPolicyRosterPin[];
  heldVersions?: readonly HeldPolicyVersion[];
  heldRosters?: readonly HeldPolicyRoster[];
  remainingCapacity: number;
  atLimit: boolean;
  disabled: boolean;
  inDrawer?: boolean;
  refusals?: ReadonlyMap<string, RecordPeriod>;
  onSelectVersion: (item: SelectedPolicyVersionPin) => void;
  onSelectVersions?: (items: SelectedPolicyVersionPin[]) => void;
  onRemoveVersion: (item: SelectedPolicyVersionPin) => void;
  onSelectRoster: (item: SelectedPolicyRosterPin) => void;
  onRemoveRoster: (item: SelectedPolicyRosterPin) => void;
  onAuthFailure: (failure?: ApiError) => void;
}) {
  const asOfDate = useAsOfDate();
  const [browsing, setBrowsing] = useState(false);
  const [loadedPolicies, setLoadedPolicies] = useState<Policy[]>();
  const [olderPolicies, setOlderPolicies] = useState<string | null>(null);
  const [loadingPolicies, setLoadingPolicies] = useState(false);
  const [policiesError, setPoliciesError] = useState("");

  const [selectedPolicyId, setSelectedPolicyId] = useState<string>("");
  const [timelineVersions, setTimelineVersions] = useState<PolicyTimelineVersion[]>();
  const [timelineLoading, setTimelineLoading] = useState(false);
  const [timelineError, setTimelineError] = useState("");
  const [timelineRetry, setTimelineRetry] = useState(0);

  const [rosterRevision, setRosterRevision] = useState<number | null>(null);
  const [rosterAsOf, setRosterAsOf] = useState("");
  const [rosterPreview, setRosterPreview] = useState<PolicyRosterResponse>();
  const [rosterLoading, setRosterLoading] = useState(false);
  const [rosterError, setRosterError] = useState("");
  const [rosterRetry, setRosterRetry] = useState(0);

  const policiesRequest = useRef<AbortController | null>(null);
  const timelineRequest = useRef<AbortController | null>(null);
  const rosterRequest = useRef<AbortController | null>(null);

  const publishedPolicies = useMemo(() => {
    const source = availablePolicies !== undefined ? availablePolicies : (loadedPolicies ?? []);
    return source.filter((policy) => policy.latestPublishedRevision !== null);
  }, [availablePolicies, loadedPolicies]);

  const selectedPolicy = useMemo(
    () => publishedPolicies.find((policy) => policy.id === selectedPolicyId),
    [publishedPolicies, selectedPolicyId],
  );

  const periodValid = Boolean(
    (asOfDate && isValidIsoDate(asOfDate))
    || (isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil),
  );

  const readPolicies = useCallback((before: string | null) => {
    if (access.role !== "operator") return;
    policiesRequest.current?.abort();
    const controller = new AbortController();
    policiesRequest.current = controller;
    setLoadingPolicies(true);
    setPoliciesError("");
    listPolicies(access, before, withRequestTimeout(controller.signal)).then(
      (page) => {
        if (controller.signal.aborted) return;
        setLoadedPolicies((current) => appendPage(current, page.items, before));
        setOlderPolicies(page.nextBefore);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure) || failure instanceof ControlScopeError) {
          onAuthFailure(failure instanceof ControlScopeError ? undefined : failure);
        } else {
          setPoliciesError("Could not load published policies.");
        }
      },
    ).finally(() => { if (!controller.signal.aborted) setLoadingPolicies(false); });
  }, [access, onAuthFailure]);

  useEffect(() => {
    if (!browsing || availablePolicies !== undefined) return;
    readPolicies(null);
    return () => {
      policiesRequest.current?.abort();
    };
  }, [availablePolicies, browsing, readPolicies]);

  useEffect(() => () => {
    policiesRequest.current?.abort();
    timelineRequest.current?.abort();
    rosterRequest.current?.abort();
  }, []);

  useEffect(() => {
    timelineRequest.current?.abort();
    setTimelineVersions(undefined);
    setTimelineError("");
    setRosterRevision(null);
    setRosterAsOf("");
    setRosterPreview(undefined);
    setRosterError("");

    if (!browsing || !selectedPolicyId || !periodValid) {
      setTimelineLoading(false);
      return;
    }

    const controller = new AbortController();
    timelineRequest.current = controller;
    setTimelineLoading(true);
    const query = asOfDate && isValidIsoDate(asOfDate)
      ? { asOf: asOfDate }
      : { from: periodFrom, to: dayBefore(periodUntil) };

    fetchPolicyTimeline(access, selectedPolicyId, query, withRequestTimeout(controller.signal)).then(
      (response) => {
        if (controller.signal.aborted) return;
        setTimelineVersions(response.versions);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure) || failure instanceof ControlScopeError) {
          onAuthFailure(failure instanceof ControlScopeError ? undefined : failure);
        } else {
          setTimelineError("Could not load policy versions for these dates.");
        }
      },
    ).finally(() => { if (!controller.signal.aborted) setTimelineLoading(false); });

    return () => controller.abort();
  }, [access, asOfDate, browsing, onAuthFailure, periodFrom, periodUntil, periodValid, selectedPolicyId, timelineRetry]);

  const inForceVersions = useMemo(
    () => (timelineVersions ?? []).filter(
      (version): version is PolicyTimelineVersion & { effectiveFrom: string } =>
        version.inForceForQuery && version.effectiveFrom !== null,
    ),
    [timelineVersions],
  );

  useEffect(() => {
    if (inForceVersions.length === 0) {
      setRosterRevision(null);
      setRosterAsOf("");
      return;
    }
    const existing = inForceVersions.find((version) => version.revision === rosterRevision);
    const active = existing ?? inForceVersions[0];
    if (!existing && active) {
      setRosterRevision(active.revision);
      setRosterAsOf(defaultRosterDate({
        asOfDate,
        periodFrom,
        periodUntil,
        effectiveFrom: active.effectiveFrom,
        supersededOn: active.supersededOn,
      }));
    }
  }, [asOfDate, inForceVersions, periodFrom, periodUntil, rosterRevision]);

  const activeRosterVersion = useMemo(
    () => inForceVersions.find((version) => version.revision === rosterRevision),
    [inForceVersions, rosterRevision],
  );

  const rosterDateError = useMemo(() => {
    if (!activeRosterVersion || !rosterAsOf) return undefined;
    if (!isValidIsoDate(rosterAsOf)) return "Enter a valid UTC date.";
    if (rosterAsOf > todayUtcIso()) {
      return "Date cannot be in the future (UTC).";
    }
    if (rosterAsOf < activeRosterVersion.effectiveFrom) {
      return "Date must be on or after this version's effective date.";
    }
    if (activeRosterVersion.supersededOn !== null && rosterAsOf >= activeRosterVersion.supersededOn) {
      return "Date must be before this version was superseded.";
    }
    if (asOfDate && isValidIsoDate(asOfDate)) {
      if (rosterAsOf > asOfDate) return "Date must be on or before the engagement's as-of date.";
      return undefined;
    }
    if (isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil)) {
      if (rosterAsOf < periodFrom || rosterAsOf >= periodUntil) {
        return "Date must fall inside the engagement's UTC period.";
      }
    }
    return undefined;
  }, [activeRosterVersion, asOfDate, periodFrom, periodUntil, rosterAsOf]);

  useEffect(() => {
    rosterRequest.current?.abort();
    setRosterPreview(undefined);
    setRosterError("");

    if (!browsing || !selectedPolicyId || !activeRosterVersion || !isValidIsoDate(rosterAsOf) || rosterDateError) {
      setRosterLoading(false);
      return;
    }

    const controller = new AbortController();
    rosterRequest.current = controller;
    setRosterLoading(true);
    fetchPolicyRosterPreview(
      access,
      selectedPolicyId,
      activeRosterVersion.revision,
      rosterAsOf,
      withRequestTimeout(controller.signal),
    ).then(
      (response) => {
        if (controller.signal.aborted) return;
        setRosterPreview(response);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure) || failure instanceof ControlScopeError) {
          onAuthFailure(failure instanceof ControlScopeError ? undefined : failure);
        } else {
          setRosterError("Could not load the acknowledgement roster preview for this date.");
        }
      },
    ).finally(() => { if (!controller.signal.aborted) setRosterLoading(false); });

    return () => controller.abort();
  }, [access, activeRosterVersion, browsing, onAuthFailure, rosterAsOf, rosterDateError, rosterRetry, selectedPolicyId]);

  const isVersionHeld = useCallback(
    (policyId: string, revision: number) =>
      heldVersions.some((item) => item.policyId === policyId && item.revision === revision),
    [heldVersions],
  );

  const isVersionSelected = useCallback(
    (policyId: string, revision: number) =>
      selectedVersions.some((item) => item.policyId === policyId && item.revision === revision),
    [selectedVersions],
  );

  const isRosterHeld = useCallback(
    (
      policyId: string,
      revision: number,
      asOfOn: string,
      roundId?: string | null,
      roundNumber?: number | null,
    ) =>
      heldRosters.some((item) => {
        if (item.policyId !== policyId || item.revision !== revision || item.asOfOn !== asOfOn) {
          return false;
        }
        if (item.roundId !== undefined && roundId !== undefined) {
          return (item.roundId ?? null) === (roundId ?? null);
        }
        if (item.roundNumber !== undefined && roundNumber !== undefined) {
          return (item.roundNumber ?? null) === (roundNumber ?? null);
        }
        return true;
      }),
    [heldRosters],
  );

  const isRosterSelected = useCallback(
    (policyId: string, revision: number, asOfOn: string, roundId?: string | null) =>
      selectedRosters.some(
        (item) =>
          policyRosterSelectionKey(item) ===
          policyRosterSelectionKey({ policyId, revision, asOfOn, roundId }),
      ),
    [selectedRosters],
  );

  const selectableInForceVersions = useMemo(() => {
    if (!selectedPolicy) return [];
    return inForceVersions.filter(
      (version) => !isVersionHeld(selectedPolicy.id, version.revision) && !isVersionSelected(selectedPolicy.id, version.revision),
    );
  }, [inForceVersions, isVersionHeld, isVersionSelected, selectedPolicy]);

  function toVersionPin(policy: Policy, version: PolicyTimelineVersion & { effectiveFrom: string }): SelectedPolicyVersionPin {
    return {
      policyId: policy.id,
      policyTitle: version.title || policy.title,
      revision: version.revision,
      effectiveFrom: version.effectiveFrom,
      supersededOn: version.supersededOn,
      revisionDigest: version.revisionDigest,
    };
  }

  function handleFreezeAllInForce() {
    if (!selectedPolicy || disabled || remainingCapacity <= 0) return;
    const toAdd = selectableInForceVersions
      .slice(0, remainingCapacity)
      .map((version) => toVersionPin(selectedPolicy, version));
    if (toAdd.length === 0) return;
    if (onSelectVersions) {
      onSelectVersions(toAdd);
    } else {
      for (const item of toAdd) onSelectVersion(item);
    }
  }

  const canAddPreviewRoster = Boolean(
    rosterPreview
    && !disabled
    && !atLimit
    && !rosterDateError
    && !isRosterHeld(
      rosterPreview.policyId,
      rosterPreview.revision,
      rosterPreview.asOfOn,
      rosterPreview.roundId,
      rosterPreview.roundNumber,
    )
    && !isRosterSelected(
      rosterPreview.policyId,
      rosterPreview.revision,
      rosterPreview.asOfOn,
      rosterPreview.roundId,
    ),
  );

  const previewRosterButtonLabel = rosterPreview
    ? (isRosterHeld(
      rosterPreview.policyId,
      rosterPreview.revision,
      rosterPreview.asOfOn,
      rosterPreview.roundId,
      rosterPreview.roundNumber,
    )
      ? "Already added"
      : isRosterSelected(
        rosterPreview.policyId,
        rosterPreview.revision,
        rosterPreview.asOfOn,
        rosterPreview.roundId,
      )
      ? "Selected"
      : "Add dated roster")
    : "Add dated roster";

  const browseButton = !browsing && (
    <Actions stretchBelow="narrow">
      <Button
        label="Browse policy versions and rosters"
        variant="secondary"
        isDisabled={disabled}
        onClick={() => setBrowsing(true)}
      />
    </Actions>
  );

  return (
    <ContentStack as="section" aria-labelledby="engagement-policy-roster-picker-heading">
      <TightStack>
        <InlineRow justify="between">
          <Heading
            level={3}
            accessibilityLevel={inDrawer ? 2 : undefined}
            id="engagement-policy-roster-picker-heading"
          >
            Frozen policy versions and acknowledgement rosters
          </Heading>
          {browseButton}
        </InlineRow>
        <Text as="p" color="secondary">
          Freeze published policy versions in force for this engagement and attach dated acknowledgement rosters with their digests. Draft and unapproved versions cannot be selected.
        </Text>
      </TightStack>

      {policiesError && <Banner status="error" role="alert" title={policiesError} />}
      {browsing && availablePolicies === undefined && !loadedPolicies && !policiesError && (
        <Spinner label="Loading published policies" />
      )}

      {browsing && (availablePolicies !== undefined || loadedPolicies !== undefined) && (
        <ContentStack>
          <Selector
            label="Policy"
            placeholder={publishedPolicies.length > 0 ? "Choose a published policy" : "No published policies yet"}
            value={selectedPolicyId}
            onChange={(value) => setSelectedPolicyId(value ?? "")}
            options={publishedPolicies.map((policy) => ({ value: policy.id, label: policy.title }))}
            isDisabled={disabled || publishedPolicies.length === 0}
          />

          {availablePolicies === undefined && olderPolicies && (
            <Actions stretchBelow="narrow">
              <Button
                label="Load older policies"
                variant="secondary"
                isDisabled={disabled}
                isLoading={loadingPolicies}
                onClick={() => readPolicies(olderPolicies)}
              />
            </Actions>
          )}

          {selectedPolicy && !periodValid && (
            <Text color="secondary">
              Enter the engagement's dates to see which published versions were in force.
            </Text>
          )}

          {selectedPolicy && periodValid && timelineLoading && (
            <Spinner label="Loading policy versions" />
          )}

          {selectedPolicy && periodValid && timelineError && (
            <Banner
              status="error"
              role="alert"
              title={timelineError}
              endContent={(
                <Button
                  label="Retry"
                  variant="secondary"
                  onClick={() => setTimelineRetry((value) => value + 1)}
                />
              )}
            />
          )}

          {selectedPolicy && periodValid && !timelineLoading && !timelineError && timelineVersions && (
            inForceVersions.length === 0 ? (
              <Text as="p" color="secondary">
                No published version of {selectedPolicy.title} was in force on this engagement's dates.
              </Text>
            ) : (
              <ContentStack>
                {!asOfDate && inForceVersions.length > 1 && selectableInForceVersions.length > 0 && (
                  <Actions stretchBelow="narrow">
                    <Button
                      label={`Freeze all ${selectableInForceVersions.length} versions in force`}
                      variant="secondary"
                      isDisabled={disabled || atLimit || remainingCapacity <= 0}
                      onClick={handleFreezeAllInForce}
                    />
                  </Actions>
                )}

                <DividerRows aria-label="Published policy versions in force">
                  {inForceVersions.map((version) => {
                    const held = isVersionHeld(selectedPolicy.id, version.revision);
                    const picked = isVersionSelected(selectedPolicy.id, version.revision);
                    const canFreeze = !disabled && !atLimit && !held && !picked;
                    const activeForRoster = activeRosterVersion?.revision === version.revision;
                    return (
                      <InlineRow key={version.revision} justify="between" vAlign="start">
                        <TightStack>
                          <Text weight="semibold">
                            Version {version.revision} · {version.title}
                          </Text>
                          <InlineFacts
                            items={[
                              <>
                                Effective <DateText value={version.effectiveFrom} />
                                {version.supersededOn
                                  ? <> – <DateText value={version.supersededOn} /></>
                                  : " · Current"}
                              </>,
                              version.approval ? (
                                <>
                                  Approved by{" "}
                                  <Person person={version.approval.reviewedBy} size="supporting" inline />
                                </>
                              ) : undefined,
                            ]}
                          />
                          <MachineText type="supporting" color="secondary" title={version.revisionDigest}>
                            {truncateMiddle(version.revisionDigest)}
                          </MachineText>
                        </TightStack>
                        <Actions stretchBelow="narrow">
                          <Button
                            label={held ? "Already added" : picked ? "Selected" : "Freeze version"}
                            variant="secondary"
                            isDisabled={!canFreeze}
                            onClick={() => {
                              if (canFreeze) onSelectVersion(toVersionPin(selectedPolicy, version));
                            }}
                          />
                          <Button
                            label={activeForRoster ? "Roster selected" : "Choose for roster"}
                            variant="ghost"
                            isDisabled={disabled || activeForRoster}
                            onClick={() => {
                              setRosterRevision(version.revision);
                              setRosterAsOf(defaultRosterDate({
                                asOfDate,
                                periodFrom,
                                periodUntil,
                                effectiveFrom: version.effectiveFrom,
                                supersededOn: version.supersededOn,
                              }));
                            }}
                          />
                        </Actions>
                      </InlineRow>
                    );
                  })}
                </DividerRows>

                {activeRosterVersion && (
                  <ContentStack>
                    <DateField
                      label={`Acknowledgement roster as-of date (Version ${activeRosterVersion.revision})`}
                      description="UTC. Shows who had acknowledged this version by the end of this day; later acknowledgements and joiners are excluded."
                      value={asDate(rosterAsOf)}
                      onChange={(next) => setRosterAsOf(next ?? "")}
                      isDisabled={disabled}
                      status={rosterDateError ? { type: "error", message: rosterDateError } : undefined}
                    />

                    {rosterLoading && <Spinner label="Loading acknowledgement roster preview" />}

                    {rosterError && (
                      <Banner
                        status="error"
                        role="alert"
                        title={rosterError}
                        endContent={(
                          <Button
                            label="Retry"
                            variant="secondary"
                            onClick={() => setRosterRetry((value) => value + 1)}
                          />
                        )}
                      />
                    )}

                    {rosterPreview && !rosterLoading && !rosterError && (
                      <InlineRow justify="between" vAlign="start">
                        <TightStack>
                          <Text weight="semibold" hasTabularNumbers>
                            Acknowledged {rosterPreview.counts.acknowledged} of {rosterPreview.counts.requiredTotal}
                          </Text>
                          <InlineFacts
                            items={[
                              <>As of <DateText value={rosterPreview.asOfOn} /></>,
                              rosterPreview.roundNumber !== null ? `Round ${rosterPreview.roundNumber}` : undefined,
                              rosterPreview.counts.overdue > 0 ? `${rosterPreview.counts.overdue} overdue` : undefined,
                              rosterPreview.counts.pending > 0 ? `${rosterPreview.counts.pending} pending` : undefined,
                              rosterPreview.counts.excluded > 0 ? `${rosterPreview.counts.excluded} excluded` : undefined,
                              rosterPreview.counts.notRequired > 0 ? `${rosterPreview.counts.notRequired} not required` : undefined,
                            ]}
                          />
                          <InlineRow>
                            <Text type="supporting" color="secondary">Roster fingerprint</Text>
                            <MachineText type="supporting" color="secondary" title={rosterPreview.rosterDigest}>
                              {truncateMiddle(rosterPreview.rosterDigest)}
                            </MachineText>
                          </InlineRow>
                        </TightStack>
                        <Actions stretchBelow="narrow">
                          <Button
                            label={previewRosterButtonLabel}
                            variant="secondary"
                            isDisabled={!canAddPreviewRoster}
                            onClick={() => {
                              if (!canAddPreviewRoster) return;
                              onSelectRoster({
                                policyId: rosterPreview.policyId,
                                policyTitle: rosterPreview.policyTitle,
                                revision: rosterPreview.revision,
                                asOfOn: rosterPreview.asOfOn,
                                roundId: rosterPreview.roundId,
                                roundNumber: rosterPreview.roundNumber,
                                counts: rosterPreview.counts,
                                rosterDigest: rosterPreview.rosterDigest,
                              });
                            }}
                          />
                        </Actions>
                      </InlineRow>
                    )}
                  </ContentStack>
                )}
              </ContentStack>
            )
          )}
        </ContentStack>
      )}

      {selectedVersions.length > 0 && (
        <Rows aria-label="Selected frozen policy versions">
          {selectedVersions.map((item) => {
            const refusal = refusals?.get(periodKey(policyVersionRecord(item)));
            const outsideWindow = !refusal
              ? versionOutsideWindowDate(item, { asOfDate, periodFrom, periodUntil })
              : null;
            return (
              <ListItem
                key={policyVersionSelectionKey(item)}
                align="start"
                data-refused-row={refusal ? "" : undefined}
                tabIndex={refusal ? -1 : undefined}
                label={(
                  <Text weight="semibold">
                    {item.policyTitle}, version {item.revision}
                  </Text>
                )}
                description={(
                  <TightStack>
                    <InlineFacts
                      items={[
                        <>
                          Effective <DateText value={item.effectiveFrom} />
                          {item.supersededOn ? <> – <DateText value={item.supersededOn} /></> : " · Current"}
                        </>,
                        "Frozen at selection",
                      ]}
                    />
                    {refusal ? (
                      <PeriodAnswerText answer={refusal} failed={false} />
                    ) : outsideWindow ? (
                      <DueText
                        date={outsideWindow.date}
                        state="outside_period"
                        prefix={outsideWindow.prefix}
                      />
                    ) : null}
                  </TightStack>
                )}
                endContent={(
                  <Button
                    label="Remove"
                    variant="ghost"
                    isDisabled={disabled}
                    onClick={() => onRemoveVersion(item)}
                  />
                )}
              />
            );
          })}
        </Rows>
      )}

      {selectedRosters.length > 0 && (
        <Rows aria-label="Selected policy acknowledgement rosters">
          {selectedRosters.map((item) => {
            const refusal = refusals?.get(periodKey(policyRosterRecord(item)));
            const outsideWindow = !refusal && isRosterOutsideWindow(item, { asOfDate, periodFrom, periodUntil });
            return (
              <ListItem
                key={policyRosterSelectionKey(item)}
                align="start"
                data-refused-row={refusal ? "" : undefined}
                tabIndex={refusal ? -1 : undefined}
                label={(
                  <Text weight="semibold">
                    {item.policyTitle}, version {item.revision} roster
                  </Text>
                )}
                description={(
                  <TightStack>
                    <InlineFacts
                      items={[
                        <>As of <DateText value={item.asOfOn} /></>,
                        item.roundNumber !== null && item.roundNumber !== undefined ? `Round ${item.roundNumber}` : undefined,
                        `Acknowledged ${item.counts.acknowledged} of ${item.counts.requiredTotal}`,
                        item.counts.overdue > 0 ? `${item.counts.overdue} overdue` : undefined,
                        item.counts.excluded > 0 ? `${item.counts.excluded} excluded` : undefined,
                      ]}
                    />
                    {refusal ? (
                      <PeriodAnswerText answer={refusal} failed={false} />
                    ) : outsideWindow ? (
                      <DueText
                        date={item.asOfOn}
                        state="outside_period"
                        prefix="As of"
                      />
                    ) : null}
                  </TightStack>
                )}
                endContent={(
                  <Button
                    label="Remove"
                    variant="ghost"
                    isDisabled={disabled}
                    onClick={() => onRemoveRoster(item)}
                  />
                )}
              />
            );
          })}
        </Rows>
      )}
    </ContentStack>
  );
}
