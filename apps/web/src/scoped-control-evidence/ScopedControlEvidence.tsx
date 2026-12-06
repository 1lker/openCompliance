import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { type ApiError, type WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { scopeKinds } from "../program-scope/transport";
import { workspaceHref } from "../routes/paths";
import { Fact } from "../ui/Fact";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { FreshnessText } from "../ui/status/FreshnessText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { PinnedChecksText } from "../ui/status/PinnedChecksText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { lacksViewCapability } from "../workspace-session/capabilities";
import {
  scopedControlHref,
  scopedTotal,
  type FreshnessCounts,
  type ScopeCheckOutcomes,
  type ScopeEvidenceControl,
} from "./transport";
import { SCOPED_EVIDENCE_HEADING_ID, useScopedControlEvidence } from "./useScopedControlEvidence";

const SKELETON_FACTS = [0, 1, 2, 3];
const SKELETON_ROWS = [0, 1, 2];

/** "Evidenced 3 of 6 · Due soon 1 · Stale 2 · Never provided 1", counts with their denominator. */
export function freshnessCountsLabel({ current, dueSoon, stale, neverProvided, evidenced, checkNotPassing }: FreshnessCounts) {
  const total = current + dueSoon + stale + neverProvided;
  const parts = [`Evidenced ${evidenced} of ${total}`, `Due soon ${dueSoon}`, `Stale ${stale}`, `Never provided ${neverProvided}`];
  if (checkNotPassing > 0) parts.push(`Held back by checks ${checkNotPassing}`);
  return parts.join(" · ");
}

/**
 * Scope-level pinned check outcomes through the shared result components: only Failed and
 * Insufficient evidence draw a badge, and only while their count is above zero.
 */
function ScopeCheckOutcomesSummary({ outcomes }: { outcomes: ScopeCheckOutcomes }) {
  const { passed, failed, insufficientEvidence, notApplicable = 0, notReported = 0 } = outcomes;
  const items: Array<{ key: string; node: ReactNode }> = [];
  if (failed > 0) {
    items.push({
      key: "failed",
      node: (
        <HStack as="span" gap={1.5} vAlign="center">
          <CheckResultBadge result="failed" />
          <Text as="span" type="body" hasTabularNumbers>{failed}</Text>
        </HStack>
      ),
    });
  }
  if (insufficientEvidence > 0) {
    items.push({
      key: "insufficient_evidence",
      node: (
        <HStack as="span" gap={1.5} vAlign="center">
          <CheckResultBadge result="insufficient_evidence" />
          <Text as="span" type="body" hasTabularNumbers>{insufficientEvidence}</Text>
        </HStack>
      ),
    });
  }
  if (notReported > 0) {
    items.push({
      key: "not_reported",
      node: (
        <HStack as="span" gap={1.5} vAlign="center">
          <LifecycleText kind="custom_rule" state="not_reported" />
          <Text as="span" type="body" hasTabularNumbers>{notReported}</Text>
        </HStack>
      ),
    });
  }
  if (passed > 0) {
    items.push({
      key: "passed",
      node: (
        <HStack as="span" gap={1.5} vAlign="center">
          <CheckResultBadge result="passed" />
          <Text as="span" type="body" hasTabularNumbers>{passed}</Text>
        </HStack>
      ),
    });
  }
  if (notApplicable > 0) {
    items.push({
      key: "not_applicable",
      node: (
        <HStack as="span" gap={1.5} vAlign="center">
          <CheckResultBadge result="not_applicable" />
          <Text as="span" type="body" hasTabularNumbers>{notApplicable}</Text>
        </HStack>
      ),
    });
  }
  if (items.length === 0) {
    return <Text as="span" color="secondary">No pinned checks</Text>;
  }
  return (
    <Text as="span" color="secondary" className="oc-facts-line">
      {items.map((item) => <Fact key={item.key}>{item.node}</Fact>)}
    </Text>
  );
}

/** Whether a control has any pinned check outcome to render, avoiding empty fact separators. */
function hasCheckOutcomes(outcomes: ScopeCheckOutcomes | undefined): outcomes is ScopeCheckOutcomes {
  if (!outcomes) return false;
  const { passed, failed, insufficientEvidence, notApplicable = 0, notReported = 0 } = outcomes;
  return passed + failed + insufficientEvidence + notApplicable + notReported > 0;
}

/** Per-control pinned check summary through the shared status components. */
function ControlCheckOutcomes({ outcomes }: { outcomes: ScopeCheckOutcomes }) {
  const { passed, failed, insufficientEvidence, notApplicable = 0, notReported = 0 } = outcomes;
  if (passed + failed + insufficientEvidence + notReported > 0) {
    return (
      <PinnedChecksText
        passed={passed}
        failed={failed}
        insufficientEvidence={insufficientEvidence}
        notReported={notReported}
      />
    );
  }
  if (notApplicable > 0) {
    return (
      <HStack as="span" gap={1.5} vAlign="center">
        <CheckResultBadge result="not_applicable" />
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {notApplicable}
        </Text>
      </HStack>
    );
  }
  return null;
}

/** Concise evidence status note for the row's status layer, without repeating revision or freshness. */
function evidenceNote(control: ScopeEvidenceControl): string | null {
  if (
    control.evidenced === false
    && (control.freshness?.state === "current" || control.freshness?.state === "due_soon")
  ) {
    return "Not counted as evidenced";
  }
  if (control.hasCurrentManualEvidence && control.hasCurrentCheckEvidence) {
    return "Manual and check evidence";
  }
  if (control.hasCurrentManualEvidence) {
    return "Manual evidence";
  }
  if (control.hasCurrentCheckEvidence) {
    return "Check evidence";
  }
  if (control.evidenceStatus === "earlier_only") {
    return "Evidence on earlier revision only";
  }
  return control.freshness ? null : "No recorded evidence";
}

/** First-load placeholder matching the selector, facts strip, and three-layer control rows. */
function ScopedEvidenceSkeleton({
  label,
  includeSelector,
  narrow,
}: {
  label: string;
  includeSelector: boolean;
  narrow: boolean;
}) {
  const facts = SKELETON_FACTS.map((fact) => (
    <VStack key={fact} gap={1}>
      <Skeleton width={narrow ? "35%" : "6rem"} height="var(--spacing-3)" radius={1} />
      <Skeleton width={narrow ? "70%" : "9rem"} height="var(--spacing-4)" radius={1} />
    </VStack>
  ));
  const content = (
    <VStack gap={3} aria-busy="true">
      <VisuallyHidden role="status">{label}</VisuallyHidden>
      <VStack gap={3} aria-hidden="true">
        {includeSelector && (
          <VStack gap={1} maxWidth="42rem">
            <Skeleton width="25%" height="var(--spacing-3)" radius={1} />
            <Skeleton width="100%" height="var(--spacing-10)" radius={1} />
          </VStack>
        )}
        {narrow ? (
          <VStack gap={2}>{facts}</VStack>
        ) : (
          <HStack gap={4} wrap="wrap">{facts}</HStack>
        )}
        <Divider />
        <VStack gap={0}>
          {SKELETON_ROWS.map((row) => (
            <VStack key={row} gap={0}>
              {row > 0 && <Divider />}
              <VStack gap={1} paddingBlock={3}>
                <Skeleton width={row % 2 === 0 ? "65%" : "50%"} height="var(--spacing-4)" radius={1} />
                <Skeleton width={row % 2 === 0 ? "45%" : "40%"} height="var(--spacing-3)" radius={1} />
                <Skeleton width={row % 2 === 0 ? "75%" : "60%"} height="var(--spacing-4)" radius={1} />
              </VStack>
            </VStack>
          ))}
        </VStack>
      </VStack>
    </VStack>
  );
  return includeSelector ? <Panel>{content}</Panel> : content;
}

/** Displays recorded control evidence readiness grouped by saved program scope entry. */
export default function ScopedControlEvidence({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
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
    loadedAt,
    refreshReadiness,
    retryReadiness,
    loadMoreControls,
    recordControlDrillDown,
    selectorRef,
    loadOlderScopesRef,
    loadMoreRef,
    controlLinks,
  } = useScopedControlEvidence(access, onAccessChange);

  // With no program scope recorded there is no evidence to show by scope; Program scope says how to record one.
  if (scopePage && scopePage.items.length === 0) return null;

  const programScopeLink = (
    <Link href={workspaceHref("program-scope")} hasUnderline>
      Program scope
    </Link>
  );
  const refreshButton = selectedScopeId && scopeStatus === "ready" ? (
    <Button
      label="Refresh scoped evidence"
      variant="secondary"
      width={narrow ? "100%" : undefined}
      isLoading={readinessStatus === "loading" && Boolean(shown)}
      isDisabled={readinessStatus === "loading"}
      onClick={() => refreshReadiness()}
    />
  ) : undefined;
  const openControlsAction = lacksViewCapability(access, "controls")
    ? undefined
    : <Link href={workspaceHref("controls")} hasUnderline>Open Controls</Link>;

  const readinessFacts = shown && (
    <>
      <MetadataListItem label={shown.counts.freshness ? "Evidence freshness" : "Current evidence"}>
        <Text as="span" hasTabularNumbers>
          {shown.counts.freshness
            ? freshnessCountsLabel(shown.counts.freshness)
            : `${shown.counts.currentEvidence} of ${scopedTotal(shown.counts)}`}
        </Text>
      </MetadataListItem>
      {shown.counts.currentCheckOutcomes && (
        <MetadataListItem label="Pinned check outcomes">
          <ScopeCheckOutcomesSummary outcomes={shown.counts.currentCheckOutcomes} />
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
    </>
  );

  return (
    <Region
      title="Control evidence by program scope"
      headingId={SCOPED_EVIDENCE_HEADING_ID}
      isFocusTarget
      meta={shown ? <>As of <CheckTimestamp value={shown.asOf} /></> : undefined}
      description="Recorded manual custody or linked check evidence by control revision. Check results and review decisions are recorded separately."
      actions={narrow ? programScopeLink : <>{programScopeLink}{refreshButton}</>}
      className="overview-workflow-section"
    >
      {narrow && refreshButton && <VStack gap={2}>{refreshButton}</VStack>}

      {scopeStatus === "loading" && !scopePage && (
        <ScopedEvidenceSkeleton label="Loading program scope entries" includeSelector narrow={narrow} />
      )}
      {scopeStatus === "unavailable" && (
        <Banner
          role="alert"
          status="warning"
          title={<Heading level={3}>Scoped control evidence unavailable</Heading>}
        />
      )}
      {scopeStatus === "error" && !scopePage && (
        <Banner
          role="alert"
          status="error"
          title={<Heading level={3}>Could not load program scope entries</Heading>}
          endContent={
            <Button
              label="Retry"
              variant="secondary"
              onClick={() => retryScopes()}
            />
          }
        />
      )}
      {scopePage && scopePage.items.length > 0 && (
        <Panel>
          <VStack gap={3}>
            <VStack gap={2} maxWidth="42rem">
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
                  description: scopeKinds[entry.kind],
                }))}
                renderValue={(option) =>
                  typeof option.description === "string"
                    ? `${option.label ?? option.value} · ${option.description}`
                    : (option.label ?? option.value)
                }
              />
              {scopePaging === "error" && (
                <Banner
                  role="alert"
                  status="error"
                  title={<Heading level={3}>Could not load older scope entries</Heading>}
                  endContent={
                    <Button
                      label="Retry"
                      variant="secondary"
                      onClick={() => loadOlderScopes(loadOlderScopesRef.current)}
                    />
                  }
                />
              )}
              {scopePage.nextBefore !== null && scopePaging !== "error" && (
                <VStack hAlign={narrow ? "stretch" : "start"}>
                  <Button
                    ref={loadOlderScopesRef}
                    label="Load older scope entries"
                    variant="secondary"
                    width={narrow ? "100%" : undefined}
                    isLoading={scopePaging === "loading"}
                    onClick={() => loadOlderScopes(loadOlderScopesRef.current)}
                  />
                </VStack>
              )}
            </VStack>

            {selectedScopeId && scopeStatus !== "unavailable" && (
              <>
                {readinessStatus === "loading" && !shown && (
                  <ScopedEvidenceSkeleton label="Loading scoped control evidence" includeSelector={false} narrow={narrow} />
                )}
                {readinessStatus === "unavailable" && (
                  <Banner
                    role="alert"
                    status="warning"
                    title={<Heading level={3}>Scoped control evidence unavailable</Heading>}
                  />
                )}
                {readinessStatus === "error" && (
                  readinessErrorKind === "load" && shown ? (
                    <Banner
                      role="alert"
                      status="warning"
                      title={<Heading level={3}>Could not refresh scoped control evidence</Heading>}
                      description={loadedAt ? <>Showing earlier results loaded <CheckTimestamp value={loadedAt} />.</> : undefined}
                      endContent={
                        <Button
                          label="Retry"
                          variant="secondary"
                          onClick={() => retryReadiness()}
                        />
                      }
                    />
                  ) : (
                    <Banner
                      role="alert"
                      status="error"
                      title={
                        <Heading level={3}>
                          {readinessErrorKind === "more"
                            ? "Could not load more scoped controls"
                            : "Could not load scoped control evidence"}
                        </Heading>
                      }
                      endContent={
                        <Button
                          label="Retry"
                          variant="secondary"
                          onClick={() => retryReadiness()}
                        />
                      }
                    />
                  )
                )}
                {shown && (
                  <VStack gap={3}>
                    {narrow ? (
                      <MetadataList label={{ position: "top" }}>{readinessFacts}</MetadataList>
                    ) : (
                      <MetadataList orientation="horizontal">{readinessFacts}</MetadataList>
                    )}

                    <Divider />

                    {shown.controls.length > 0 ? (
                      <List aria-label="Scoped controls" hasDividers edge="flush">
                        {shown.controls.map((control) => {
                          const note = evidenceNote(control);
                          const outcomes = hasCheckOutcomes(control.currentCheckOutcomes) ? (
                            <ControlCheckOutcomes outcomes={control.currentCheckOutcomes} />
                          ) : null;
                          return (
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
                                <VStack gap={1}>
                                  <MemberPerson
                                    person={control.owner}
                                    operator={control.ownerActive}
                                    secondary={`Owner · Revision ${control.revision}`}
                                    inline
                                  />
                                  {(control.freshness || outcomes || note) && (
                                    <Text as="span" type="supporting" color="secondary" className="oc-facts-line">
                                      {control.freshness && (
                                        <Fact>
                                          <FreshnessText state={control.freshness.state} date={control.freshness.date} />
                                        </Fact>
                                      )}
                                      {outcomes && <Fact>{outcomes}</Fact>}
                                      {note && <Fact>{note}</Fact>}
                                    </Text>
                                  )}
                                </VStack>
                              }
                            />
                          );
                        })}
                      </List>
                    ) : shown.counts.earlierScopeOnly > 0 ? (
                      <EmptyState
                        isCompact
                        headingLevel={3}
                        title="No current applicable controls in this scope"
                        description={`${shown.counts.earlierScopeOnly} applicable ${shown.counts.earlierScopeOnly === 1 ? "control has" : "controls have"} scope links only on earlier revisions. Update their current revisions on Controls to include them here.`}
                        actions={openControlsAction}
                      />
                    ) : (
                      <EmptyState
                        isCompact
                        headingLevel={3}
                        title="No controls assigned to this scope"
                        description="Link applicable controls to this scope entry on Controls to track their evidence here."
                        actions={openControlsAction}
                      />
                    )}

                    {shown.nextBefore && readinessStatus !== "error" && (
                      <VStack hAlign={narrow ? "stretch" : "start"}>
                        <Button
                          label="Load more scoped controls"
                          variant="secondary"
                          width={narrow ? "100%" : undefined}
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
        </Panel>
      )}
    </Region>
  );
}
