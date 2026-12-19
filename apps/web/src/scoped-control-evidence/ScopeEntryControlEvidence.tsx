import { formatInlineCount, translate } from "../i18n/securityOperations";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { workspaceHref } from "../routes/paths";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { ContentStack, EmptyState, Facts, InlineFacts, InlineRow, ListRow, PageFailure, RecordPages, Rows } from "../ui/layout";
import { DescriptionTip } from "../ui/DescriptionTip";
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
import { TextLink } from "../ui/layout/TextLink";

/**
 * Scope-level pinned check outcomes through the shared result components: only Failed and
 * Insufficient evidence draw a badge, and only while their count is above zero.
 */
function ScopeCheckOutcomesSummary({ outcomes }: { outcomes: ScopeCheckOutcomes }) {
  const { t } = useTranslation("security-operations");
  const { passed, failed, insufficientEvidence, notApplicable = 0, notReported = 0 } = outcomes;
  const items: ReactNode[] = [];
  if (failed > 0) {
    items.push(
      <InlineRow key="failed" as="span" wrap="nowrap">
        <CheckResultBadge result="failed" />
        <Text as="span" hasTabularNumbers>{formatInlineCount(failed)}</Text>
      </InlineRow>,
    );
  }
  if (insufficientEvidence > 0) {
    items.push(
      <InlineRow key="insufficient_evidence" as="span" wrap="nowrap">
        <CheckResultBadge result="insufficient_evidence" />
        <Text as="span" hasTabularNumbers>{formatInlineCount(insufficientEvidence)}</Text>
      </InlineRow>,
    );
  }
  if (notReported > 0) {
    items.push(
      <InlineRow key="not_reported" as="span" wrap="nowrap">
        <LifecycleText kind="custom_rule" state="not_reported" />
        <Text as="span" hasTabularNumbers>{formatInlineCount(notReported)}</Text>
      </InlineRow>,
    );
  }
  if (passed > 0) {
    items.push(
      <InlineRow key="passed" as="span" wrap="nowrap">
        <CheckResultBadge result="passed" />
        <Text as="span" hasTabularNumbers>{formatInlineCount(passed)}</Text>
      </InlineRow>,
    );
  }
  if (notApplicable > 0) {
    items.push(
      <InlineRow key="not_applicable" as="span" wrap="nowrap">
        <CheckResultBadge result="not_applicable" />
        <Text as="span" hasTabularNumbers>{formatInlineCount(notApplicable)}</Text>
      </InlineRow>,
    );
  }
  if (items.length === 0) {
    return <Text as="span" color="secondary">{t("scope.noChecks")}</Text>;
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
          {formatInlineCount(notApplicable)}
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
    return translate("scope.notEvidenced");
  }
  if (control.hasCurrentManualEvidence && control.hasCurrentCheckEvidence) {
    return translate("scope.bothEvidence");
  }
  if (control.hasCurrentManualEvidence) {
    return translate("scope.manualEvidence");
  }
  if (control.hasCurrentCheckEvidence) {
    return translate("scope.checkEvidence");
  }
  if (control.evidenceStatus === "earlier_only") {
    return translate("scope.onlyEarlier");
  }
  return control.freshness ? null : translate("scope.noEvidence");
}

function Count({ children }: { children: ReactNode }) {
  return <Text as="span" hasTabularNumbers>{children}</Text>;
}

/** The recorded control evidence of one program scope entry, for the entry's peek. */
export default function ScopeEntryControlEvidence({ access, scopeEntryId }: {
  access: WorkspaceAccess;
  scopeEntryId: string;
}) {
  const { t } = useTranslation("security-operations");
  const evidence = useScopedControlEvidence(access, scopeEntryId);
  const { data } = evidence;

  const controlsLink = lacksViewCapability(access, "controls")
    ? undefined
    : <TextLink href={workspaceHref("controls")} type="inherit">{t("common.controls")}</TextLink>;
  const busy = evidence.isLoading || evidence.isRefreshing || evidence.isReadingPage;

  const freshness = data?.counts.freshness;
  const freshnessTotal = freshness
    ? freshness.current + freshness.dueSoon + freshness.stale + freshness.neverProvided
    : undefined;

  return (
    <PeekBlock
      title={t("scope.controlEvidence")}
      actions={(
        <Button
          label={t("common.refresh")}
          variant="secondary"
          isLoading={evidence.isRefreshing}
          isDisabled={busy}
          onClick={evidence.refresh}
        />
      )}
    >
      <ContentStack>
        {evidence.isLoading && (
          <PendingBox label={t("scope.loading")}>
            <ConnectionSkeletonBody />
          </PendingBox>
        )}
        {evidence.failed && !data && (
          <PageFailure
            kind="load"
            headingLevel={3}
            title={t("scope.loadError")}
            onRetry={evidence.refresh}
          />
        )}
        {data && evidence.failed && (
          <PageFailure
            kind="refresh"
            headingLevel={3}
            title={t("scope.refreshError")}
            loadedAt={evidence.loadedAt}
            onRetry={evidence.refresh}
          />
        )}
        {data && (
          <>
            {data.controls.length > 0 && (
              <>
                {(freshnessTotal ?? data.counts.currentEvidence) > 0 && (
                  <Facts placement="peek" aria-label={t("scope.freshness")}>
                    {freshness && freshnessTotal !== undefined ? (
                      <>
                        {freshness.evidenced > 0 && <MetadataListItem label={t("scope.evidenced")}>
                          <Count>{t("scope.amount", { number: formatInlineCount(freshness.evidenced), total: formatInlineCount(freshnessTotal) })}</Count>
                        </MetadataListItem>}
                        {freshness.dueSoon > 0 && <MetadataListItem label={t("scope.dueSoon")}><Count>{formatInlineCount(freshness.dueSoon)}</Count></MetadataListItem>}
                        {freshness.stale > 0 && <MetadataListItem label={t("scope.stale")}><Count>{formatInlineCount(freshness.stale)}</Count></MetadataListItem>}
                        {freshness.neverProvided > 0 && <MetadataListItem label={t("scope.neverProvided")}><Count>{formatInlineCount(freshness.neverProvided)}</Count></MetadataListItem>}
                        {freshness.checkNotPassing > 0 && (
                          <MetadataListItem label={t("scope.heldBack")}><Count>{formatInlineCount(freshness.checkNotPassing)}</Count></MetadataListItem>
                        )}
                      </>
                    ) : (
                      <MetadataListItem label={t("scope.currentEvidence")}>
                        <Count>{t("scope.amount", { number: formatInlineCount(data.counts.currentEvidence), total: formatInlineCount(scopedTotal(data.counts)) })}</Count>
                      </MetadataListItem>
                    )}
                  </Facts>
                )}
                <Facts placement="peek" aria-label={t("scope.byRevision")}>
                  {hasCheckOutcomes(data.counts.currentCheckOutcomes) && (
                    <MetadataListItem label={t("scope.pinnedOutcomes")}>
                      <ScopeCheckOutcomesSummary outcomes={data.counts.currentCheckOutcomes} />
                    </MetadataListItem>
                  )}
                  {data.counts.earlierEvidenceOnly > 0 && <MetadataListItem label={t("scope.earlierOnly")}>
                    <Count>{formatInlineCount(data.counts.earlierEvidenceOnly)}</Count>
                  </MetadataListItem>}
                  {data.counts.noEvidence > 0 && <MetadataListItem label={t("scope.missingEvidence")}><Count>{formatInlineCount(data.counts.noEvidence)}</Count></MetadataListItem>}
                  {data.counts.earlierScopeOnly > 0 && <MetadataListItem label={t("scope.oldLinks")}>
                    <Count>{formatInlineCount(data.counts.earlierScopeOnly)}</Count>
                  </MetadataListItem>}
                  <MetadataListItem label={t("scope.asOf")}><CheckTimestamp value={data.asOf} /></MetadataListItem>
                </Facts>
              </>
            )}

            {data.controls.length > 0 ? (
              <OriginScope origin={data.scopeEntry.name}>
                <Rows aria-label={t("scope.scopedControls")}>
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
                            secondary={[t("common.owner"), t("scope.revision", { revision: formatInlineCount(control.revision) })]}
                            size="supporting"
                            inline
                          />
                        )}
                        metaTitle={control.owner && t("scope.ownerRevision", { name: personName(control.owner), revision: formatInlineCount(control.revision) })}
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
                <Text as="span" color="secondary">
                  {controlsLink ? <Trans ns="security-operations" i18nKey="scope.update" components={{ controls: controlsLink }} /> : t("scope.oldLinks")}
                  <DescriptionTip
                    inline
                    title={t("scope.oldLinks")}
                    description={t("scope.earlier", {
                      count: data.counts.earlierScopeOnly,
                      number: formatInlineCount(data.counts.earlierScopeOnly),
                    })}
                  />
                </Text>
              </EmptyState>
            ) : (
              <EmptyState variant="first-use" placement="region">
                {t("scope.empty")}
                {controlsLink && <>{" "}<Trans ns="security-operations" i18nKey="scope.link" components={{ controls: controlsLink }} /></>}
              </EmptyState>
            )}

            {!evidence.failed && (
              <RecordPages
                label={t("scope.pages")}
                page={evidence.pageNumber}
                hasMore={data.nextBefore !== null}
                pageSize={REGISTER_PAGE_SIZE}
                itemCount={data.controls.length}
                isDisabled={busy}
                onChange={evidence.goTo}
                failure={evidence.pageFailed
                  ? { title: t("scope.pageError"), onRetry: evidence.retryPage, isRetrying: evidence.isReadingPage }
                  : undefined}
              />
            )}
          </>
        )}
      </ContentStack>
    </PeekBlock>
  );
}
