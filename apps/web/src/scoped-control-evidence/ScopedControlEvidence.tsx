import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { type ApiError, type WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { scopeKinds } from "../program-scope/transport";
import { workspaceHref } from "../routes/paths";
import { Actions, ContentStack, Facts, InlineFacts, InlineRow, ItemLines, Region, Rows } from "../ui/layout";
import { ConnectionSkeletonBody, PendingBox } from "../ui/states/PageSkeleton";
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
  const items: ReactNode[] = [];
  if (failed > 0) {
    items.push(
      <InlineRow key="failed" as="span" wrap="nowrap">
        <CheckResultBadge result="failed" />
        <Text as="span" hasTabularNumbers>{failed}</Text>
      </InlineRow>,
    );
  }
  if (insufficientEvidence > 0) {
    items.push(
      <InlineRow key="insufficient_evidence" as="span" wrap="nowrap">
        <CheckResultBadge result="insufficient_evidence" />
        <Text as="span" hasTabularNumbers>{insufficientEvidence}</Text>
      </InlineRow>,
    );
  }
  if (notReported > 0) {
    items.push(
      <InlineRow key="not_reported" as="span" wrap="nowrap">
        <LifecycleText kind="custom_rule" state="not_reported" />
        <Text as="span" hasTabularNumbers>{notReported}</Text>
      </InlineRow>,
    );
  }
  if (passed > 0) {
    items.push(
      <InlineRow key="passed" as="span" wrap="nowrap">
        <CheckResultBadge result="passed" />
        <Text as="span" hasTabularNumbers>{passed}</Text>
      </InlineRow>,
    );
  }
  if (notApplicable > 0) {
    items.push(
      <InlineRow key="not_applicable" as="span" wrap="nowrap">
        <CheckResultBadge result="not_applicable" />
        <Text as="span" hasTabularNumbers>{notApplicable}</Text>
      </InlineRow>,
    );
  }
  if (items.length === 0) {
    return <Text as="span" color="secondary">No pinned checks</Text>;
  }
  return <InlineFacts tone="body" items={items} />;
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
      <InlineRow as="span" wrap="nowrap">
        <CheckResultBadge result="not_applicable" />
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {notApplicable}
        </Text>
      </InlineRow>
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

/** Displays recorded control evidence readiness grouped by saved program scope entry. */
export default function ScopedControlEvidence({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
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
      actions={<>{programScopeLink}{refreshButton}</>}
    >
      {scopeStatus === "loading" && !scopePage && (
        <PendingBox label="Loading program scope entries">
          <ConnectionSkeletonBody />
        </PendingBox>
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
        <ContentStack>
          <ContentStack>
            <FormLayout>
              <Selector
                ref={selectorRef}
                label="Program scope"
                value={selectedScopeId}
                onChange={(value) => {
                  if (value) selectScope(value);
                }}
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
            </FormLayout>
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
              <Actions stretchBelow="narrow">
                <Button
                  ref={loadOlderScopesRef}
                  label="Load older scope entries"
                  variant="secondary"
                  isLoading={scopePaging === "loading"}
                  onClick={() => loadOlderScopes(loadOlderScopesRef.current)}
                />
              </Actions>
            )}
          </ContentStack>

          {selectedScopeId && scopeStatus !== "unavailable" && (
            <>
              {readinessStatus === "loading" && !shown && (
                <PendingBox label="Loading scoped control evidence">
                  <ConnectionSkeletonBody />
                </PendingBox>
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
                <ContentStack>
                  <Facts>{readinessFacts}</Facts>

                  <Divider />

                  {shown.controls.length > 0 ? (
                    <Rows aria-label="Scoped controls">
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
                              <ItemLines>
                                <MemberPerson
                                  person={control.owner}
                                  operator={control.ownerActive}
                                  secondary={`Owner · Revision ${control.revision}`}
                                  inline
                                />
                                {(control.freshness || outcomes || note) && (
                                  <InlineFacts
                                    items={[
                                      control.freshness && (
                                        <FreshnessText key="freshness" state={control.freshness.state} date={control.freshness.date} />
                                      ),
                                      outcomes,
                                      note,
                                    ]}
                                  />
                                )}
                              </ItemLines>
                            }
                          />
                        );
                      })}
                    </Rows>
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
                    <Actions stretchBelow="narrow">
                      <Button
                        label="Load more scoped controls"
                        variant="secondary"
                        ref={loadMoreRef}
                        isLoading={readinessStatus === "loading"}
                        onClick={() => loadMoreControls(loadMoreRef.current)}
                      />
                    </Actions>
                  )}
                </ContentStack>
              )}
            </>
          )}
        </ContentStack>
      )}
    </Region>
  );
}
