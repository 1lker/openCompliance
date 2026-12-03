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
import { type ApiError, type WorkspaceAccess } from "../api";
import { scopeKinds } from "../program-scope/transport";
import { CheckTimestamp } from "../WorkspaceOverview";
import {
  scopedControlHref,
  type RecordedEvidenceStatus,
  type ScopeEvidenceControl,
} from "./transport";
import { useScopedControlEvidence } from "./useScopedControlEvidence";

const statusLabels: Record<RecordedEvidenceStatus, string> = {
  current: "Current revision evidence",
  earlier_only: "Earlier-revision evidence only",
  none: "Missing evidence",
};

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

  return (
    <VStack
      as="section"
      aria-labelledby="scoped-control-evidence-heading"
      gap={3}
      style={{ overflowWrap: "anywhere" }}
    >
      <Heading level={2} id="scoped-control-evidence-heading" ref={headingRef} tabIndex={-1}>
        Control evidence by program scope
      </Heading>
      <Text as="p" type="supporting" color="secondary">
        Recorded manual custody or linked check evidence by control revision. Evidence presence does not establish a passing check result or reviewer disposition.
      </Text>
      <HStack gap={3} wrap="wrap" vAlign="center">
        <Link href="/?view=program-scope" hasUnderline>
          Program scope
        </Link>
        {selectedScopeId && scopeStatus === "ready" && (
          <Button
            label="Refresh scoped evidence"
            variant="ghost"
            isLoading={readinessStatus === "loading" && Boolean(shown)}
            isDisabled={readinessStatus === "loading"}
            onClick={() => refreshReadiness()}
          />
        )}
      </HStack>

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
        <Text as="p" color="secondary">
          No program scope entries recorded yet.
        </Text>
      )}

      {scopePage && scopePage.items.length > 0 && (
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
                isLoading={scopePaging === "loading"}
                onClick={() => loadOlderScopes(loadOlderScopesRef.current)}
              />
            </VStack>
          )}
        </VStack>
      )}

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
            <>
              <MetadataList label={{ position: "top" }}>
                <MetadataListItem label="Selected scope">
                  <Text as="span">
                    {shown.scopeEntry.name} · {scopeKinds[shown.scopeEntry.kind]} · Scope{" "}
                    <Code>{shown.scopeEntry.id}</Code>
                  </Text>
                </MetadataListItem>
                <MetadataListItem label="Current revision evidence">
                  <Text as="span" hasTabularNumbers>
                    {shown.counts.currentEvidence}
                  </Text>
                </MetadataListItem>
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
                <List aria-label="Scoped controls" density="compact" hasDividers>
                  {shown.controls.map((control) => (
                    <ListItem
                      key={control.id}
                      label={
                        <Link
                          href={scopedControlHref(control.id, control.revision)}
                          hasUnderline
                          style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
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
                          <Text type="supporting" weight="semibold">
                            {statusLabels[control.evidenceStatus]}
                          </Text>
                          <Text type="supporting">{evidenceDetail(control)}</Text>
                          <Text type="supporting">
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
                    ref={loadMoreRef}
                    isLoading={readinessStatus === "loading"}
                    onClick={() => loadMoreControls(loadMoreRef.current)}
                  />
                </VStack>
              )}
            </>
          )}
        </>
      )}
    </VStack>
  );
}
