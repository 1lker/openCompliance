import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { workspaceHref } from "../routes/paths";
import { Actions, ContentStack, EmptyState, Facts, InlineFacts, InlineRow, ListRow, PageFailure, Rows } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { personName } from "../ui/personName";
import { ConnectionSkeletonBody, PendingBox } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { FreshnessText } from "../ui/status/FreshnessText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { PinnedChecksText } from "../ui/status/PinnedChecksText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { useScopedControlEvidence } from "./queries";
import {
  scopedControlHref,
  scopedTotal,
  type ScopeCheckOutcomes,
  type ScopeEvidenceControl,
} from "./transport";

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
  return <InlineFacts separator="space" items={items} />;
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

function Count({ children }: { children: ReactNode }) {
  return <Text as="span" hasTabularNumbers>{children}</Text>;
}

/** The recorded control evidence of one program scope entry, for the entry's peek. */
export default function ScopeEntryControlEvidence({ access, scopeEntryId }: {
  access: WorkspaceAccess;
  scopeEntryId: string;
}) {
  const evidence = useScopedControlEvidence(access, scopeEntryId);
  const { data } = evidence;
  const listRef = useRef<HTMLDivElement>(null);
  const loadMoreRef = useRef<HTMLButtonElement>(null);
  // Set when the last page of controls is read from the button that was focused: the button leaves with it.
  const pendingFocus = useRef<{ known: Set<string> } | undefined>(undefined);

  useLayoutEffect(() => {
    const move = pendingFocus.current;
    pendingFocus.current = undefined;
    if (!move || !data || data.nextBefore !== null) return;
    if (document.activeElement !== document.body) return;
    const firstNew = data.controls.find((control) => !move.known.has(control.id));
    const row = firstNew
      ? listRef.current?.querySelector<HTMLElement>(`a[href="${scopedControlHref(firstNew.id, firstNew.revision)}"]`)
      : undefined;
    row?.focus();
  }, [data]);

  function loadMore() {
    if (data && document.activeElement === loadMoreRef.current) {
      pendingFocus.current = { known: new Set(data.controls.map((control) => control.id)) };
    }
    evidence.loadMore();
  }

  const controlsLink = lacksViewCapability(access, "controls")
    ? undefined
    : <Link href={workspaceHref("controls")} type="inherit" hasUnderline>Controls</Link>;
  const busy = evidence.isLoading || evidence.isRefreshing || evidence.isLoadingMore;

  const freshness = data?.counts.freshness;
  const freshnessTotal = freshness
    ? freshness.current + freshness.dueSoon + freshness.stale + freshness.neverProvided
    : undefined;

  return (
    <PeekBlock
      title="Control evidence"
      actions={(
        <Button
          label="Refresh"
          variant="secondary"
          isLoading={evidence.isRefreshing}
          isDisabled={busy}
          onClick={evidence.refresh}
        />
      )}
    >
      <ContentStack containerRef={listRef}>
        {evidence.isLoading && (
          <PendingBox label="Loading control evidence">
            <ConnectionSkeletonBody />
          </PendingBox>
        )}
        {evidence.failed && !data && (
          <PageFailure
            kind="load"
            headingLevel={3}
            title="Could not load control evidence"
            onRetry={evidence.refresh}
          />
        )}
        {data && evidence.failed && (
          <PageFailure
            kind="refresh"
            headingLevel={3}
            title="Control evidence could not be refreshed"
            loadedAt={evidence.loadedAt}
            onRetry={evidence.refresh}
          />
        )}
        {data && !evidence.failed && evidence.loadMoreFailed && (
          <PageFailure
            kind="refresh"
            headingLevel={3}
            title="More scoped controls could not be loaded"
            onRetry={loadMore}
            isRetrying={evidence.isLoadingMore}
          />
        )}
        {data && (
          <>
            <Facts placement="peek" aria-label="Evidence freshness">
              {freshness && freshnessTotal !== undefined ? (
                <>
                  <MetadataListItem label="Evidenced">
                    <Count>{freshness.evidenced} of {freshnessTotal}</Count>
                  </MetadataListItem>
                  <MetadataListItem label="Due soon"><Count>{freshness.dueSoon}</Count></MetadataListItem>
                  <MetadataListItem label="Stale"><Count>{freshness.stale}</Count></MetadataListItem>
                  <MetadataListItem label="Never provided"><Count>{freshness.neverProvided}</Count></MetadataListItem>
                  {freshness.checkNotPassing > 0 && (
                    <MetadataListItem label="Held back by checks"><Count>{freshness.checkNotPassing}</Count></MetadataListItem>
                  )}
                </>
              ) : (
                <MetadataListItem label="Current evidence">
                  <Count>{data.counts.currentEvidence} of {scopedTotal(data.counts)}</Count>
                </MetadataListItem>
              )}
            </Facts>
            <Facts placement="peek" aria-label="Evidence by revision">
              {data.counts.currentCheckOutcomes && (
                <MetadataListItem label="Pinned check outcomes">
                  <ScopeCheckOutcomesSummary outcomes={data.counts.currentCheckOutcomes} />
                </MetadataListItem>
              )}
              <MetadataListItem label="Earlier-revision evidence only">
                <Count>{data.counts.earlierEvidenceOnly}</Count>
              </MetadataListItem>
              <MetadataListItem label="Missing evidence"><Count>{data.counts.noEvidence}</Count></MetadataListItem>
              <MetadataListItem label="Scope links on older revisions only">
                <Count>{data.counts.earlierScopeOnly}</Count>
              </MetadataListItem>
              <MetadataListItem label="As of"><CheckTimestamp value={data.asOf} /></MetadataListItem>
            </Facts>

            {data.controls.length > 0 ? (
              <OriginScope origin={data.scopeEntry.name}>
                <Rows aria-label="Scoped controls">
                  {data.controls.map((control) => {
                    const note = evidenceNote(control);
                    const outcomes = hasCheckOutcomes(control.currentCheckOutcomes) ? (
                      <ControlCheckOutcomes outcomes={control.currentCheckOutcomes} />
                    ) : null;
                    return (
                      <ListRow
                        key={control.id}
                        title={control.title}
                        href={scopedControlHref(control.id, control.revision)}
                        meta={(
                          <MemberPerson
                            person={control.owner}
                            operator={control.ownerActive}
                            secondary={["Owner", `Revision ${control.revision}`]}
                            size="supporting"
                            inline
                          />
                        )}
                        metaTitle={control.owner && `${personName(control.owner)} · Owner · Revision ${control.revision}`}
                        body={(control.freshness || outcomes || note) ? (
                          <InlineFacts
                            items={[
                              control.freshness && (
                                <FreshnessText key="freshness" state={control.freshness.state} date={control.freshness.date} />
                              ),
                              outcomes,
                              note,
                            ]}
                          />
                        ) : undefined}
                      />
                    );
                  })}
                </Rows>
              </OriginScope>
            ) : data.counts.earlierScopeOnly > 0 ? (
              <EmptyState variant="first-use" placement="region">
                No current applicable controls are linked to this scope entry. {data.counts.earlierScopeOnly} applicable{" "}
                {data.counts.earlierScopeOnly === 1 ? "control has" : "controls have"} scope links on earlier revisions only.
                {controlsLink && <> Update their current revisions on {controlsLink}.</>}
              </EmptyState>
            ) : (
              <EmptyState variant="first-use" placement="region">
                No controls are linked to this scope entry yet.{controlsLink && <> Link them on {controlsLink}.</>}
              </EmptyState>
            )}

            {data.nextBefore && !evidence.failed && (
              <Actions stretchBelow="narrow">
                <Button
                  ref={loadMoreRef}
                  label="Load more scoped controls"
                  variant="secondary"
                  isLoading={evidence.isLoadingMore}
                  isDisabled={evidence.isRefreshing}
                  onClick={loadMore}
                />
              </Actions>
            )}
          </>
        )}
      </ContentStack>
    </PeekBlock>
  );
}
