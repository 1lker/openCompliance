import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { type ApiError, type WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { scopeKinds } from "../program-scope/transport";
import { Fact } from "../ui/Fact";
import { Panel } from "../ui/Panel";
import { FreshnessText } from "../ui/status/FreshnessText";
import { CheckTimestamp } from "../WorkspaceOverview";
import {
  scopedControlHref,
  type FreshnessCounts,
  type ScopeCheckOutcomes,
  type ScopeEvidenceControl,
} from "./transport";
import { useScopedControlEvidence } from "./useScopedControlEvidence";
import { workspaceHref } from "../routes/paths";

/** "Evidenced 3 of 6 · Due soon 1 · Stale 2 · Never provided 1", counts with their denominator. */
export function freshnessCountsLabel({ current, dueSoon, stale, neverProvided, evidenced, checkNotPassing }: FreshnessCounts) {
  const total = current + dueSoon + stale + neverProvided;
  const parts = [`Evidenced ${evidenced} of ${total}`, `Due soon ${dueSoon}`, `Stale ${stale}`, `Never provided ${neverProvided}`];
  if (checkNotPassing > 0) parts.push(`Held back by checks ${checkNotPassing}`);
  return parts.join(" · ");
}

/** Each count of pinned check outcomes as one fact, so a narrow line never splits a count from its outcome. */
function checkOutcomeFacts({ passed, failed, insufficientEvidence, notApplicable, notReported }: ScopeCheckOutcomes) {
  const facts = [`${passed} passed`, `${failed} failed`, `${insufficientEvidence} insufficient evidence`];
  if (notReported) facts.push(`${notReported} not reported`);
  if (notApplicable) facts.push(`${notApplicable} not applicable`);
  return facts;
}

function evidenceDetail(control: ScopeEvidenceControl): string {
  if (control.hasCurrentManualEvidence || control.hasCurrentCheckEvidence) {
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

  // With no program scope recorded there is no evidence to show by scope; Program scope says how to record one.
  if (scopePage && scopePage.items.length === 0) return null;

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
          <Link href={workspaceHref("program-scope")} hasUnderline>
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
                description: scopeKinds[entry.kind],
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
                    label="Retry"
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
                      label="Retry"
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
                        {shown.scopeEntry.name} · {scopeKinds[shown.scopeEntry.kind]}
                      </Text>
                    </MetadataListItem>
                    {shown.counts.freshness && (
                      <MetadataListItem label="Evidence freshness">
                        <Text as="span" hasTabularNumbers>
                          {freshnessCountsLabel(shown.counts.freshness)}
                        </Text>
                      </MetadataListItem>
                    )}
                    {shown.counts.currentCheckOutcomes && (
                      <MetadataListItem label="Pinned check outcomes">
                        <Text as="span" hasTabularNumbers className="oc-facts-line">
                          {checkOutcomeFacts(shown.counts.currentCheckOutcomes).map((fact) => <Fact key={fact}>{fact}</Fact>)}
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
                    <MetadataListItem label="As of">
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
                                  Not counted as evidenced while a pinned check failed, lacks evidence or is not reported
                                </Text>
                              )}
                              <Text type="supporting" color="secondary">
                                {evidenceDetail(control)}
                              </Text>
                              {control.currentCheckOutcomes
                                && (control.hasCurrentCheckEvidence || Boolean(control.currentCheckOutcomes.notApplicable)) && (
                                <Text type="supporting" color="secondary" className="oc-facts-line">
                                  {checkOutcomeFacts(control.currentCheckOutcomes).map((fact, index) => (
                                    <Fact key={fact}>{index === 0 ? `Pinned checks: ${fact}` : fact}</Fact>
                                  ))}
                                </Text>
                              )}
                              <MemberPerson
                                person={control.owner}
                                operator={control.ownerActive}
                                secondary={`Owner · Revision ${control.revision}`}
                              />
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
        </Panel>
      )}
    </VStack>
  );
}
