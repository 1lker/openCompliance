import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { listPolicies, type Policy } from "../policies/transport";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, DividerRows, InlineFacts, InlineRow, MachineText, PageFailure, Rows, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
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
import { rosterOutsideWindowDate, versionOutsideWindowDate } from "./policyTrayItems";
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
  effectiveFrom?: string;
  supersededOn?: string | null;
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
  embedded = false,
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
  /** Renders inline inside the single Evidence section without a competing heading or duplicate selected lists. */
  embedded?: boolean;
  refusals?: ReadonlyMap<string, RecordPeriod>;
  onSelectVersion: (item: SelectedPolicyVersionPin) => void;
  onSelectVersions?: (items: SelectedPolicyVersionPin[]) => void;
  onRemoveVersion?: (item: SelectedPolicyVersionPin) => void;
  onSelectRoster: (item: SelectedPolicyRosterPin) => void;
  onRemoveRoster?: (item: SelectedPolicyRosterPin) => void;
  onAuthFailure: (failure?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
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

  const rosterFields = useRef<HTMLDivElement | null>(null);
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
          setPoliciesError(translate("couldNotLoadPublishedPolicies"));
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
          setTimelineError(translate("couldNotLoadPolicyVersionsForTheseDates"));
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
    if (!isValidIsoDate(rosterAsOf)) return auditT("enterAValidUTCDate");
    if (rosterAsOf > todayUtcIso()) {
      return auditT("dateCannotBeInTheFutureUTC");
    }
    if (rosterAsOf < activeRosterVersion.effectiveFrom) {
      return auditT("dateMustBeOnOrAfterThisVersionS");
    }
    if (activeRosterVersion.supersededOn !== null && rosterAsOf >= activeRosterVersion.supersededOn) {
      return auditT("dateMustBeBeforeThisVersionWasSuperseded");
    }
    if (asOfDate && isValidIsoDate(asOfDate)) {
      if (rosterAsOf > asOfDate) return auditT("dateMustBeOnOrBeforeTheEngagementS");
      return undefined;
    }
    if (isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil)) {
      if (rosterAsOf < periodFrom || rosterAsOf >= periodUntil) {
        return auditT("dateMustFallInsideTheEngagementSUTCPeriod");
      }
    }
    return undefined;
  }, [auditT, activeRosterVersion, asOfDate, periodFrom, periodUntil, rosterAsOf]);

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
          setRosterError(translate("couldNotLoadTheAcknowledgementRosterPreviewForThis"));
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
      ? auditT("alreadyAdded")
      : isRosterSelected(
        rosterPreview.policyId,
        rosterPreview.revision,
        rosterPreview.asOfOn,
        rosterPreview.roundId,
      )
      ? auditT("selected")
      : auditT("addDatedRoster"))
    : auditT("addDatedRoster");

  const toggleButton = (
    <Actions stretchBelow="narrow">
      <Button
        type="button"
        label={browsing ? auditT("hidePolicyVersionsAndRosters") : auditT("browsePolicyVersionsAndRosters")}
        variant="secondary"
        aria-expanded={browsing}
        aria-controls={browsing ? "engagement-policy-roster-controls" : undefined}
        isDisabled={disabled}
        onClick={() => setBrowsing((open) => !open)}
      />
    </Actions>
  );

  return (
    <ContentStack
      as={embedded ? undefined : "section"}
      aria-labelledby={embedded ? undefined : "engagement-policy-roster-picker-heading"}
    >
      {embedded ? (
        <TightStack>
          <Text as="p" color="secondary">{auditT("policiesPickedAbovePinVersionsInForceForThese")}</Text>
          {toggleButton}
        </TightStack>
      ) : (
        <TightStack>
          <InlineRow justify="between">
            <Heading
              level={3}
              accessibilityLevel={inDrawer ? 2 : undefined}
              id="engagement-policy-roster-picker-heading"
            >{auditT("frozenPolicyVersionsAndAcknowledgementRosters")}</Heading>
            {toggleButton}
          </InlineRow>
          <Text as="p" color="secondary">{auditT("pinSpecificPublishedPolicyVersionsOrDatedAcknowledgementRosters")}</Text>
        </TightStack>
      )}

      {browsing && (
        <ContentStack id="engagement-policy-roster-controls">
          {policiesError && (
            <PageFailure
              kind={loadedPolicies ? "refresh" : "load"}
              announcement="alert"
              title={policiesError}
              isRetrying={loadingPolicies}
              onRetry={() => readPolicies(loadedPolicies ? olderPolicies : null)}
            />
          )}
          {availablePolicies === undefined && !loadedPolicies && !policiesError && (
            <RegionSkeleton label={auditT("loadingPublishedPolicies")} rows={2} />
          )}

          {(availablePolicies !== undefined || loadedPolicies !== undefined) && (
            <>
          <Selector
            label={auditT("policy")}
            placeholder={publishedPolicies.length > 0 ? auditT("chooseAPublishedPolicy") : auditT("noPublishedPoliciesYet")}
            value={selectedPolicyId}
            onChange={(value) => setSelectedPolicyId(value ?? "")}
            options={publishedPolicies.map((policy) => ({ value: policy.id, label: policy.title }))}
            isDisabled={disabled || publishedPolicies.length === 0}
          />

          {availablePolicies === undefined && olderPolicies && !policiesError && (
            <Actions stretchBelow="narrow">
              <Button
                label={auditT("loadOlderPolicies")}
                variant="secondary"
                isDisabled={disabled}
                isLoading={loadingPolicies}
                onClick={() => readPolicies(olderPolicies)}
              />
            </Actions>
          )}

          {selectedPolicy && !periodValid && (
            <Text color="secondary">{auditT("enterTheEngagementSDatesToSeeWhichPublished")}</Text>
          )}

          {selectedPolicy && periodValid && timelineLoading && (
            <RegionSkeleton label={auditT("loadingPolicyVersions")} rows={2} />
          )}

          {selectedPolicy && periodValid && timelineError && (
            <PageFailure
              kind="load"
              title={timelineError}
              onRetry={() => setTimelineRetry((value) => value + 1)}
            />
          )}

          {selectedPolicy && periodValid && !timelineLoading && !timelineError && timelineVersions && (
            inForceVersions.length === 0 ? (
              <Text as="p" color="secondary">{auditT("noVersionInForce", { title: selectedPolicy.title })}</Text>
            ) : (
              <ContentStack>
                {!asOfDate && inForceVersions.length > 1 && selectableInForceVersions.length > 0 && (
                  <Actions stretchBelow="narrow">
                    <Button
                      label={auditT("freezeAllValueVersionsInForce", { value: inlineCount(selectableInForceVersions.length) })}
                      variant="secondary"
                      isDisabled={disabled || atLimit || remainingCapacity <= 0}
                      onClick={handleFreezeAllInForce}
                    />
                  </Actions>
                )}

                <DividerRows aria-label={auditT("publishedPolicyVersionsInForce")}>
                  {inForceVersions.map((version) => {
                    const held = isVersionHeld(selectedPolicy.id, version.revision);
                    const picked = isVersionSelected(selectedPolicy.id, version.revision);
                    const canFreeze = !disabled && !atLimit && !held && !picked;
                    const activeForRoster = activeRosterVersion?.revision === version.revision;
                    const isOfVersion = (roster: { policyId: string; revision: number }) =>
                      roster.policyId === selectedPolicy.id && roster.revision === version.revision;
                    const hasRoster = selectedRosters.some(isOfVersion) || heldRosters.some(isOfVersion);
                    return (
                      <InlineRow key={version.revision} justify="between" vAlign="start">
                        <TightStack>
                          <Text weight="semibold">{auditT("versionVersionNumberTitle", { title: version.title, versionNumber: inlineCount(version.revision) })}
                          </Text>
                          <InlineFacts
                            items={[
                              <>{auditT("effective")} <DateText value={version.effectiveFrom} />
                                {version.supersededOn && <> – <DateText value={version.supersededOn} /></>}
                              </>,
                              !version.supersededOn && auditT("current"),
                              version.approval
                                ? auditT("approvedByDisplayName", { displayName: version.approval.reviewedBy.displayName })
                                : undefined,
                            ]}
                          />
                          <MachineText type="supporting" color="secondary" title={version.revisionDigest}>
                            {truncateMiddle(version.revisionDigest)}
                          </MachineText>
                        </TightStack>
                        <Actions stretchBelow="narrow">
                          <Button
                            label={held ? auditT("alreadyAdded") : picked ? auditT("selected") : auditT("freezeVersion")}
                            variant="secondary"
                            isDisabled={!canFreeze}
                            onClick={() => {
                              if (canFreeze) onSelectVersion(toVersionPin(selectedPolicy, version));
                            }}
                          />
                          <Button
                            label={activeForRoster && hasRoster ? auditT("rosterSelected") : auditT("chooseForRoster")}
                            variant="ghost"
                            isDisabled={disabled || (activeForRoster && hasRoster)}
                            onClick={() => {
                              rosterFields.current?.querySelector("input")?.focus();
                              if (activeForRoster) return;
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
                  <ContentStack containerRef={rosterFields}>
                    <DateField
                      label={auditT("acknowledgementRosterAsOfDateVersionRevision", { revision: inlineCount(activeRosterVersion.revision) })}
                      labelTooltip={auditT("utcShowsWhoHadAcknowledgedThisVersionByThe")}
                      value={asDate(rosterAsOf)}
                      onChange={(next) => setRosterAsOf(next ?? "")}
                      isDisabled={disabled}
                      status={rosterDateError ? { type: "error", message: rosterDateError } : undefined}
                    />

                    {rosterLoading && <RegionSkeleton label={auditT("loadingAcknowledgementRosterPreview")} rows={2} />}

                    {rosterError && (
                      <PageFailure
                        kind="load"
                        title={rosterError}
                        onRetry={() => setRosterRetry((value) => value + 1)}
                      />
                    )}

                    {rosterPreview && !rosterLoading && !rosterError && (
                      <InlineRow justify="between" vAlign="start">
                        <TightStack>
                          <Text weight="semibold" hasTabularNumbers>{auditT("acknowledgedAcknowledgedOfRequiredTotal", { acknowledged: inlineCount(rosterPreview.counts.acknowledged), requiredTotal: inlineCount(rosterPreview.counts.requiredTotal) })}
                          </Text>
                          <InlineFacts
                            items={[
                              <>{auditT("asOf")} <DateText value={rosterPreview.asOfOn} /></>,
                              rosterPreview.roundNumber !== null ? auditT("roundRoundNumber", { roundNumber: inlineCount(rosterPreview.roundNumber) }) : undefined,
                              rosterPreview.counts.overdue > 0 ? auditT("overdueOverdue", { overdue: inlineCount(rosterPreview.counts.overdue) }) : undefined,
                              rosterPreview.counts.pending > 0 ? auditT("pendingPending", { pending: inlineCount(rosterPreview.counts.pending) }) : undefined,
                              rosterPreview.counts.excluded > 0 ? auditT("excludedExcluded", { excluded: inlineCount(rosterPreview.counts.excluded) }) : undefined,
                              rosterPreview.counts.notRequired > 0 ? auditT("notrequiredNotRequired", { notRequired: inlineCount(rosterPreview.counts.notRequired) }) : undefined,
                            ]}
                          />
                          <InlineRow>
                            <Text type="supporting" color="secondary">{auditT("rosterFingerprint")}</Text>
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
                                effectiveFrom: rosterPreview.effectiveFrom,
                                supersededOn: rosterPreview.supersededOn,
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
            </>
          )}
        </ContentStack>
      )}

      {!embedded && selectedVersions.length > 0 && (
        <Rows aria-label={auditT("selectedFrozenPolicyVersions")}>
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
                    {auditT("policyWithVersion", { title: item.policyTitle, revision: inlineCount(item.revision) })}
                  </Text>
                )}
                description={(
                  <TightStack>
                    <InlineFacts
                      items={[
                        <>{auditT("effective")} <DateText value={item.effectiveFrom} />
                          {item.supersededOn && <> – <DateText value={item.supersededOn} /></>}
                        </>,
                        !item.supersededOn && auditT("current"),
                        auditT("frozenAtSelection"),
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
                    label={auditT("remove")}
                    variant="ghost"
                    isDisabled={disabled}
                    onClick={() => onRemoveVersion?.(item)}
                  />
                )}
              />
            );
          })}
        </Rows>
      )}

      {!embedded && selectedRosters.length > 0 && (
        <Rows aria-label={auditT("selectedPolicyAcknowledgementRosters")}>
          {selectedRosters.map((item) => {
            const refusal = refusals?.get(periodKey(policyRosterRecord(item)));
            const outsideWindow = !refusal
              ? rosterOutsideWindowDate(item, { asOfDate, periodFrom, periodUntil })
              : null;
            return (
              <ListItem
                key={policyRosterSelectionKey(item)}
                align="start"
                data-refused-row={refusal ? "" : undefined}
                tabIndex={refusal ? -1 : undefined}
                label={(
                  <Text weight="semibold">
                    {auditT("policyWithRoster", { title: item.policyTitle, revision: inlineCount(item.revision) })}</Text>
                )}
                description={(
                  <TightStack>
                    <InlineFacts
                      items={[
                        <>{auditT("asOf")} <DateText value={item.asOfOn} /></>,
                        item.roundNumber !== null && item.roundNumber !== undefined ? auditT("roundRoundNumber", { roundNumber: inlineCount(item.roundNumber) }) : undefined,
                        auditT("acknowledgedAcknowledgedOfRequiredTotal", { acknowledged: inlineCount(item.counts.acknowledged), requiredTotal: inlineCount(item.counts.requiredTotal) }),
                        item.counts.overdue > 0 ? auditT("overdueOverdue", { overdue: inlineCount(item.counts.overdue) }) : undefined,
                        item.counts.excluded > 0 ? auditT("excludedExcluded", { excluded: inlineCount(item.counts.excluded) }) : undefined,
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
                    label={auditT("remove")}
                    variant="ghost"
                    isDisabled={disabled}
                    onClick={() => onRemoveRoster?.(item)}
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
