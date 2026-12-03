import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect } from "react";
import { type ApiError, type WorkspaceAccess } from "../api";
import type { ScopedControlsSnapshot } from "../overview-workflow/workflowState";
import { scopeKinds } from "../program-scope/transport";
import { FreshnessText } from "../ui/status/FreshnessText";
import { CheckTimestamp } from "../WorkspaceOverview";
import {
  scopedControlHref,
  type FreshnessCounts,
  type RecordedEvidenceStatus,
  type ScopeCheckOutcomes,
  type ScopeEvidenceControl,
} from "./transport";
import { useScopedControlEvidence } from "./useScopedControlEvidence";

const statusLabels: Record<RecordedEvidenceStatus, string> = {
  current: "Current revision evidence",
  earlier_only: "Earlier-revision evidence only",
  none: "Missing evidence",
};

/** "Evidenced 3 of 6 · Due soon 1 · Stale 2 · Never provided 1", counts with their denominator. */
export function freshnessCountsLabel({ current, dueSoon, stale, neverProvided, evidenced, checkNotPassing }: FreshnessCounts) {
  const total = current + dueSoon + stale + neverProvided;
  const parts = [`Evidenced ${evidenced} of ${total}`, `Due soon ${dueSoon}`, `Stale ${stale}`, `Never provided ${neverProvided}`];
  if (checkNotPassing > 0) parts.push(`Held back by checks ${checkNotPassing}`);
  return parts.join(" · ");
}

function checkOutcomesLabel({ passed, failed, insufficientEvidence }: ScopeCheckOutcomes) {
  return `${passed} passed · ${failed} failed · ${insufficientEvidence} insufficient evidence`;
}

function evidenceDetail(control: ScopeEvidenceControl): string {
  if (control.evidenceStatus === "current") {
    if (control.hasCurrentManualEvidence && control.hasCurrentCheckEvidence) {
      return `Manual custody and linked check evidence on revision ${control.revision}`;
    }
    if (control.hasCurrentManualEvidence) {
      return `Manual custody evidence on revision ${control.revision}`;
    }
    return `Linked check evidence on revision ${control.revision}`;
  }
  if (control.evidenceStatus === "earlier_only") {
    return `No evidence on current revision ${control.revision}; recorded evidence exists only on an earlier scoped revision`;
  }
  return `No manual custody or linked check evidence recorded on revision ${control.revision} or earlier scoped revisions`;
}

/** Displays recorded control evidence readiness grouped by saved program scope entry. */
export default function ScopedControlEvidence({
  access,
  onAccessChange,
  onSnapshot,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onSnapshot?: (snapshot: ScopedControlsSnapshot) => void;
}) {
  const {
    scopeStatus,
    scopePaging,
    scopePage,
    selectedScopeId,
    selectScope,
    loadOlderScopes,
    retryScopes,
    readinessStatus,
    readinessErrorKind,
    shown,
    refreshReadiness,
    retryReadiness,
    loadMoreControls,
    recordControlDrillDown,
    headingRef,
    selectorRef,
    loadOlderScopesRef,
    loadMoreRef,
    controlLinks,
  } = useScopedControlEvidence(access, onAccessChange);

  useEffect(() => {
    if (!onSnapshot) return;
    if (scopeStatus === "unavailable" || readinessStatus === "unavailable") {
      onSnapshot({ phase: "unavailable" });
      return;
    }
    if ((scopeStatus === "error" && !scopePage) || readinessStatus === "error") {
      onSnapshot({ phase: "error" });
      return;
    }
    if (scopePage && scopePage.items.length === 0) {
      onSnapshot({ phase: "ready_empty_scopes" });
      return;
    }
    if (shown && readinessStatus === "ready") {
      const firstGap = shown.controls.find((c) => c.evidenceStatus !== "current");
      const firstLinked = shown.controls.find((c) => c.evidenceStatus === "current") ?? shown.controls[0];
      const firstCheckGap = shown.controls.find(({ currentCheckOutcomes }) =>
        currentCheckOutcomes && (currentCheckOutcomes.failed > 0 || currentCheckOutcomes.insufficientEvidence > 0),
      );
      onSnapshot({
        phase: "ready",
        scopeName: shown.scopeEntry.name,
        currentEvidence: shown.counts.currentEvidence,
        earlierEvidenceOnly: shown.counts.earlierEvidenceOnly,
        noEvidence: shown.counts.noEvidence,
        earlierScopeOnly: shown.counts.earlierScopeOnly,
        currentCheckOutcomes: shown.counts.currentCheckOutcomes,
        freshness: shown.counts.freshness,
        firstCheckGapHref: firstCheckGap ? scopedControlHref(firstCheckGap.id, firstCheckGap.revision) : undefined,
        firstGapHref: firstGap ? scopedControlHref(firstGap.id, firstGap.revision) : undefined,
        firstLinkedHref: firstLinked ? scopedControlHref(firstLinked.id, firstLinked.revision) : undefined,
      });
      return;
    }
    onSnapshot({ phase: "loading" });
  }, [onSnapshot, readinessStatus, scopePage, scopeStatus, shown]);

  return (
    <VStack
      as="section"
      aria-labelledby="scoped-control-evidence-heading"
      gap={2}
      className="overview-workflow-section"
    >
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
        <Heading level={2} id="scoped-control-evidence-heading" ref={headingRef} tabIndex={-1}>
          Control evidence by program scope
        </Heading>
        <HStack gap={3} wrap="wrap" vAlign="center">
          <Link href="/?view=program-scope" hasUnderline>
            Program scope
          </Link>
          {selectedScopeId && scopeStatus === "ready" && (
            <Button
              label="Refresh scoped evidence"
              variant="ghost"
              size="sm"
              isLoading={readinessStatus === "loading" && Boolean(shown)}
              isDisabled={readinessStatus === "loading"}
              onClick={() => refreshReadiness()}
            />
          )}
        </HStack>
      </HStack>

      <Text as="p" type="supporting" color="secondary">
        Recorded manual custody or linked check evidence by control revision. Check results and review decisions are recorded separately.
      </Text>

      {scopeStatus === "loading" && !scopePage && <Spinner label="Loading program scope entries" />}
      {scopeStatus === "unavailable" && (
        <Banner role="alert" status="warning" title="Scoped control evidence is unavailable." />
      )}
      {scopeStatus === "error" && !scopePage && (
        <Banner
          role="alert"
          status="error"
          title="Could not load program scope entries."
          endContent={
            <Button
              label="Retry loading program scope entries"
              variant="secondary"
              onClick={() => retryScopes()}
            />
          }
        />
      )}
      {scopePage && scopePage.items.length === 0 && (
        <Text as="p" color="secondary" className="overview-quiet-empty">
          No program scope entries recorded yet.
        </Text>
      )}

      {scopePage && scopePage.items.length > 0 && (
        <VStack gap={3} className="overview-surface overview-surface-padded">
          <VStack gap={2} maxWidth="38rem">
            <Selector
              ref={selectorRef}
              label="Program scope"
              value={selectedScopeId}
              onChange={(value) => {
                if (value) selectScope(value);
              }}
              width="100%"
              options={scopePage.items.map((entry) => ({
                value: entry.id,
                label: entry.name,
                description: `${scopeKinds[entry.kind]} · Scope ${entry.id}`,
              }))}
              renderValue={(option) =>
                typeof option.description === "string"
                  ? `${option.label ?? option.value} (${option.description})`
                  : (option.label ?? option.value)
              }
            />
            {scopePaging === "error" && (
              <Banner
                role="alert"
                status="error"
                title="Could not load older scope entries."
                endContent={
                  <Button
                    label="Retry loading older scope entries"
                    variant="secondary"
                    onClick={() => loadOlderScopes(loadOlderScopesRef.current)}
                  />
                }
              />
            )}
            {scopePage.nextBefore !== null && scopePaging !== "error" && (
              <VStack hAlign="start">
                <Button
                  ref={loadOlderScopesRef}
                  label="Load older scope entries"
                  variant="secondary"
                  size="sm"
                  isLoading={scopePaging === "loading"}
                  onClick={() => loadOlderScopes(loadOlderScopesRef.current)}
                />
              </VStack>
            )}
          </VStack>

          {selectedScopeId && scopeStatus !== "unavailable" && (
            <>
              {readinessStatus === "loading" && !shown && (
                <Spinner label="Loading scoped control evidence" />
              )}
              {readinessStatus === "unavailable" && (
                <Banner role="alert" status="warning" title="Scoped control evidence is unavailable." />
              )}
              {readinessStatus === "error" && (
                <Banner
                  role="alert"
                  status="error"
                  title={
                    readinessErrorKind === "more"
                      ? "Could not load more scoped controls."
                      : "Could not load scoped control evidence."
                  }
                  endContent={
                    <Button
                      label="Retry loading scoped control evidence"
                      variant="secondary"
                      onClick={() => retryReadiness()}
                    />
                  }
                />
              )}
              {shown && (
                <VStack gap={3}>
                  <MetadataList label={{ position: "top" }} columns="multi">
                    <MetadataListItem label="Selected scope">
                      <Text as="span">
                        {shown.scopeEntry.name} · {scopeKinds[shown.scopeEntry.kind]} · Scope{" "}
                        <Code>{shown.scopeEntry.id}</Code>
                      </Text>
                    </MetadataListItem>
                    {shown.counts.freshness && (
                      <MetadataListItem label="Evidence freshness">
                        <Text as="span" hasTabularNumbers>
                          {freshnessCountsLabel(shown.counts.freshness)}
                        </Text>
                      </MetadataListItem>
                    )}
                    <MetadataListItem label="Current revision evidence">
                      <Text as="span" hasTabularNumbers>
                        {shown.counts.currentEvidence}
                      </Text>
                    </MetadataListItem>
                    {shown.counts.currentCheckOutcomes && (
                      <MetadataListItem label="Pinned check outcomes">
                        <Text as="span" hasTabularNumbers>
                          {checkOutcomesLabel(shown.counts.currentCheckOutcomes)}
                        </Text>
                      </MetadataListItem>
                    )}
                    <MetadataListItem label="Earlier-revision evidence only">
                      <Text as="span" hasTabularNumbers>
                        {shown.counts.earlierEvidenceOnly}
                      </Text>
                    </MetadataListItem>
                    <MetadataListItem label="Missing evidence">
                      <Text as="span" hasTabularNumbers>
                        {shown.counts.noEvidence}
                      </Text>
                    </MetadataListItem>
                    <MetadataListItem label="Scope links on older revisions only">
                      <Text as="span" hasTabularNumbers>
                        {shown.counts.earlierScopeOnly}
                      </Text>
                    </MetadataListItem>
                    <MetadataListItem label="As of (UTC)">
                      <CheckTimestamp value={shown.asOf} />
                    </MetadataListItem>
                  </MetadataList>

                  {shown.controls.length > 0 ? (
                    <List aria-label="Scoped controls" density="compact" hasDividers edge="flush">
                      {shown.controls.map((control) => (
                        <ListItem
                          key={control.id}
                          label={
                            <Link
                              href={scopedControlHref(control.id, control.revision)}
                              hasUnderline
                              className="overview-prewrap-link"
                              onClick={(event) => recordControlDrillDown(event, control.id)}
                              ref={(element) => {
                                if (element) controlLinks.current.set(control.id, element);
                                else controlLinks.current.delete(control.id);
                              }}
                            >
                              {control.title}
                            </Link>
                          }
                          description={
                            <VStack gap={0.5}>
                              {control.freshness && (
                                <FreshnessText state={control.freshness.state} date={control.freshness.date} />
                              )}
                              {control.evidenced === false
                                && (control.freshness?.state === "current" || control.freshness?.state === "due_soon") && (
                                <Text type="supporting" color="secondary">
                                  Not counted as evidenced while a pinned check failed or lacks evidence
                                </Text>
                              )}
                              <Text type="supporting" weight="semibold">
                                {statusLabels[control.evidenceStatus]}
                              </Text>
                              <Text type="supporting" color="secondary">
                                {evidenceDetail(control)}
                              </Text>
                              {control.hasCurrentCheckEvidence && control.currentCheckOutcomes && (
                                <Text type="supporting" color="secondary">
                                  Pinned checks: {checkOutcomesLabel(control.currentCheckOutcomes)}
                                </Text>
                              )}
                              <Text type="supporting" color="secondary">
                                Control <Code>{control.id}</Code> · Revision {control.revision} · Owner{" "}
                                <Code>{control.ownerMemberId}</Code>
                                {control.ownerActive ? "" : " (inactive)"}
                              </Text>
                            </VStack>
                          }
                        />
                      ))}
                    </List>
                  ) : shown.counts.earlierScopeOnly > 0 ? (
                    <Text as="p" color="secondary">
                      No current applicable control revisions are assigned to this scope.{" "}
                      {shown.counts.earlierScopeOnly} applicable{" "}
                      {shown.counts.earlierScopeOnly === 1 ? "control has" : "controls have"} scope
                      links only on earlier revisions.
                    </Text>
                  ) : (
                    <Text as="p" color="secondary">
                      No current applicable controls are assigned to this scope.
                    </Text>
                  )}

                  {shown.nextBefore && readinessStatus !== "error" && (
                    <VStack hAlign="start">
                      <Button
                        label="Load more scoped controls"
                        variant="secondary"
                        size="sm"
                        ref={loadMoreRef}
                        isLoading={readinessStatus === "loading"}
                        onClick={() => loadMoreControls(loadMoreRef.current)}
                      />
                    </VStack>
                  )}
                </VStack>
              )}
            </>
          )}
        </VStack>
      )}
    </VStack>
  );
}
