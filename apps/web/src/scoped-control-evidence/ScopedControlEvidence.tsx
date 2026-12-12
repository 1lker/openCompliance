import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, type MouseEvent, type ReactNode } from "react";
import { type ApiError, type WorkspaceAccess } from "../api";
import { LoadedAt, metaLine, useHomeRead } from "../home/homeReads";
import { MemberPerson } from "../people/useMemberPeople";
import { scopeKinds } from "../program-scope/transport";
import { workspaceHref } from "../routes/paths";
import { Actions, ContentStack, EmptyState, Facts, InlineFacts, InlineRow, ListRow, Region, Rows } from "../ui/layout";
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

/** "Evidenced 3 of 6 · Due soon 1 · Stale 2 · Never provided 1", the count with its denominator, then each state that has a control in it. */
export function freshnessCountsLabel({ current, dueSoon, stale, neverProvided, evidenced, checkNotPassing }: FreshnessCounts) {
  const total = current + dueSoon + stale + neverProvided;
  const parts = [`Evidenced ${evidenced} of ${total}`];
  if (dueSoon > 0) parts.push(`Due soon ${dueSoon}`);
  if (stale > 0) parts.push(`Stale ${stale}`);
  if (neverProvided > 0) parts.push(`Never provided ${neverProvided}`);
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
    shown,
    loadedAt,
    refreshReadiness,
    retryReadiness,
    loadMoreControls,
    recordControlDrillDown,
    selectorRef,
    loadOlderScopesRef,
    loadMoreRef,
  } = useScopedControlEvidence(access, onAccessChange);

  // A failed read is the page's one banner; its Retry reads again what failed: the scope list, older scope entries or the evidence.
  const readFailed = Boolean(selectedScopeId) && scopeStatus !== "unavailable" && readinessStatus === "error";
  const failedRead = scopeStatus === "error" || scopePaging === "error" || readFailed;
  const retryRead = useCallback(() => {
    if (scopeStatus === "error") {
      retryScopes();
      return;
    }
    if (scopePaging === "error") loadOlderScopes(loadOlderScopesRef.current);
    if (readFailed) retryReadiness();
  }, [loadOlderScopes, loadOlderScopesRef, readFailed, retryReadiness, retryScopes, scopePaging, scopeStatus]);
  useHomeRead("scopedEvidence", {
    failed: failedRead,
    hasResult: scopePage !== undefined && (!readFailed || Boolean(shown)),
    retry: retryRead,
  });

  // A click on a control's link, or anywhere on its row, remembers where Home was before it leaves for the control.
  const recordRowDrillDown = (event: MouseEvent<HTMLElement>) => {
    const href = event.target instanceof Element ? event.target.closest("a[href]")?.getAttribute("href") : null;
    const control = href ? shown?.controls.find((candidate) => scopedControlHref(candidate.id, candidate.revision) === href) : undefined;
    if (control) recordControlDrillDown(event, control.id);
  };

  // With no program scope recorded there is no evidence to show by scope; Program scope says how to record one.
  if (scopePage && scopePage.items.length === 0) return null;

  const openControlsAction = lacksViewCapability(access, "controls")
    ? undefined
    : <Button label="Open Controls" variant="ghost" href={workspaceHref("controls")} />;
  const regionMenu = selectedScopeId && scopeStatus === "ready" ? (
    <MoreMenu
      label="More actions for control evidence by program scope"
      alignment="end"
      items={[
        { label: "Open program scope", href: workspaceHref("program-scope") },
        {
          label: "Refresh scoped evidence",
          isDisabled: readinessStatus === "loading",
          onClick: () => refreshReadiness(),
        },
      ]}
    />
  ) : undefined;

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
        {shown.counts.earlierEvidenceOnly > 0 ? (
          <Text as="span" hasTabularNumbers>
            {shown.counts.earlierEvidenceOnly}
          </Text>
        ) : null}
      </MetadataListItem>
      <MetadataListItem label="Missing evidence">
        {shown.counts.noEvidence > 0 ? (
          <Text as="span" hasTabularNumbers>
            {shown.counts.noEvidence}
          </Text>
        ) : null}
      </MetadataListItem>
      <MetadataListItem label="Scope links on older revisions only">
        {shown.counts.earlierScopeOnly > 0 ? (
          <Text as="span" hasTabularNumbers>
            {shown.counts.earlierScopeOnly}
          </Text>
        ) : null}
      </MetadataListItem>
    </>
  );

  return (
    <Region
      title="Control evidence by program scope"
      headingId={SCOPED_EVIDENCE_HEADING_ID}
      isFocusTarget
      meta={metaLine([
        shown && <>As of <CheckTimestamp value={shown.asOf} /></>,
        failedRead && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      menu={regionMenu}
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
      {scopeStatus === "error" && !scopePage && <Text color="secondary">Not available</Text>}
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
              {readinessStatus === "error" && !shown && <Text color="secondary">Not available</Text>}
              {shown && (
                <ContentStack>
                  <Facts>{readinessFacts}</Facts>

                  {shown.controls.length > 0 ? (
                    <div onClickCapture={recordRowDrillDown}>
                      <Rows aria-label="Scoped controls">
                        {shown.controls.map((control) => {
                          const note = evidenceNote(control);
                          const outcomes = hasCheckOutcomes(control.currentCheckOutcomes) ? (
                            <ControlCheckOutcomes outcomes={control.currentCheckOutcomes} />
                          ) : null;
                          return (
                            <ListRow
                              key={control.id}
                              title={control.title}
                              href={scopedControlHref(control.id, control.revision)}
                              body={(
                                <InlineFacts
                                  items={[
                                    <MemberPerson
                                      key="owner"
                                      person={control.owner}
                                      operator={control.ownerActive}
                                      secondary={`Owner · Revision ${control.revision}`}
                                      inline
                                    />,
                                    control.freshness && (
                                      <FreshnessText key="freshness" state={control.freshness.state} date={control.freshness.date} />
                                    ),
                                    outcomes,
                                    note,
                                  ]}
                                />
                              )}
                            />
                          );
                        })}
                      </Rows>
                    </div>
                  ) : shown.counts.earlierScopeOnly > 0 ? (
                    <EmptyState variant="first-use" placement="region" action={openControlsAction}>
                      {`${shown.counts.earlierScopeOnly} applicable ${shown.counts.earlierScopeOnly === 1 ? "control has" : "controls have"} scope links only on earlier revisions`}
                    </EmptyState>
                  ) : (
                    <EmptyState variant="first-use" placement="region" action={openControlsAction}>
                      No controls assigned to this scope
                    </EmptyState>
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
