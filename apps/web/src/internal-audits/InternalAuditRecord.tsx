import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { TabCount } from "../ui/layout/TabCount";
import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { listControls } from "../controls/transport";
import { listEveryScopeEntry, scopeKinds } from "../program-scope/transport";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  ListRow,
  Page,
  PageFailure,
  DividerRows,
  Rows,
  TightStack,
  useTabPanelIds,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import {
  governanceKeys,
  internalAuditDetailQuery,
  useEveryGovernanceRecord,
  useGovernanceRevisionHistory,
} from "./queries";
import { engagementBackLink } from "./EngagementBackLink";
import { useFrameworkReferenceLabels } from "./frameworks";
import { InternalAuditRevisionItem } from "./RevisionHistoryEntries";
import { internalAuditHref, nonconformityHref, type AuditRecordTab } from "./route";
import { InternalAuditOutcome } from "./InternalAuditOutcome";
import { AuditStatusText, FindingGradeText } from "./StatusBadges";
import { listInternalAuditRevisions } from "./transport";
import type { InternalAudit, InternalAuditDetail, InternalAuditFinding, PinnedGovernanceRead } from "./types";
import { Pager, RecordNotFound } from "../ui/states";

const TABS: readonly AuditRecordTab[] = ["overview", "findings", "history"];

function resolveTab(raw: string | null): AuditRecordTab {
  return TABS.includes(raw as AuditRecordTab) ? (raw as AuditRecordTab) : "overview";
}

function ProseBlock({ label, children }: { label: string; children: ReactNode }) {
  return (
    <TightStack>
      <Text type="label" color="secondary">{label}</Text>
      {children}
    </TightStack>
  );
}

function InternalAuditHistory({
  access,
  audit,
  auditedControls,
  scopeEntries,
  findings,
  formatFramework,
  pinned,
  revisionCount,
}: {
  access: WorkspaceAccess;
  audit: InternalAudit;
  auditedControls: readonly InternalAuditDetail["auditedControls"][number][];
  scopeEntries: readonly InternalAuditDetail["scopeEntries"][number][];
  findings: readonly InternalAuditFinding[];
  formatFramework: (code: string) => string;
  pinned?: PinnedGovernanceRead;
  revisionCount: number;
}) {
  const { t } = useTranslation("audit-review");
  const [page, setPage] = useState(1);
  const pinnedRevision = pinned?.revision;
  const pinnedEngagementId = pinned?.engagementId;
  const pinnedScope = useMemo<PinnedGovernanceRead | undefined>(
    () => (pinnedRevision !== undefined || pinnedEngagementId
      ? {
          ...(pinnedRevision !== undefined ? { revision: pinnedRevision } : {}),
          ...(pinnedEngagementId ? { engagementId: pinnedEngagementId } : {}),
        }
      : undefined),
    [pinnedRevision, pinnedEngagementId],
  );
  const queryKey = useMemo(
    () => governanceKeys.auditRevisions(access, audit.id, pinnedScope),
    [access, audit.id, pinnedScope],
  );
  const readRevisions = useCallback(
    (before: string | null, signal: AbortSignal) => listInternalAuditRevisions(access, audit.id, before, signal, pinnedScope),
    [access, audit.id, pinnedScope],
  );
  const revisions = useGovernanceRevisionHistory({
    queryKey,
    readRevisions,
    totalCount: revisionCount,
    pageNumber: page,
  });

  const needsControlLookup = useMemo(() => {
    if (access.role !== "operator" || lacksViewCapability(access, "controls")) return false;
    const known = new Set(auditedControls.map((control) => control.id));
    return revisions.allRevisions.some((entry) => entry.auditedControlIds?.some((id) => !known.has(id)) ?? false);
  }, [access, auditedControls, revisions.allRevisions]);

  const needsScopeLookup = useMemo(() => {
    if (!reachesSection(access, "scopedControlEvidence")) return false;
    const known = new Set(scopeEntries.map((entry) => entry.id));
    return revisions.allRevisions.some((entry) => entry.scopeEntryIds?.some((id) => !known.has(id)) ?? false);
  }, [access, scopeEntries, revisions.allRevisions]);

  const readControls = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listControls(access, before, signal).then((result) => ({ items: result.controls, nextBefore: result.nextBefore })),
    [access],
  );
  const readScopeEntries = useCallback(
    (before: string | null, signal: AbortSignal) => listEveryScopeEntry(access, before, signal),
    [access],
  );
  const controlsLookup = useEveryGovernanceRecord(
    governanceKeys.selectorControls(access),
    readControls,
    needsControlLookup,
  );
  const scopeEntriesLookup = useEveryGovernanceRecord(
    governanceKeys.historyScopeEntries(access),
    readScopeEntries,
    needsScopeLookup,
  );

  const controlLabels = useMemo(() => {
    const map = new Map<string, string>();
    for (const control of controlsLookup.items) map.set(control.id, control.title);
    for (const control of auditedControls) map.set(control.id, control.title);
    return map;
  }, [auditedControls, controlsLookup.items]);

  const scopeEntryLabels = useMemo(() => {
    const map = new Map<string, string>();
    for (const entry of scopeEntriesLookup.items) map.set(entry.id, entry.name);
    for (const entry of scopeEntries) map.set(entry.id, entry.name);
    return map;
  }, [scopeEntries, scopeEntriesLookup.items]);

  return (
    <Region title={t("revisionHistory")}>
      {revisions.status === "unavailable" ? (
        <PageFailure kind="denied" title={t("revisionHistoryIsNotAvailable")} />
      ) : (
        <ContentStack>
          {revisions.status === "error" && (
            <PageFailure
              kind={revisions.loaded ? "refresh" : "load"}
              announcement="alert"
              title={t("couldNotLoadRevisionHistory")}
              description={revisions.loaded ? t("showingLoadedRevisions") : undefined}
              onRetry={revisions.retry}
            />
          )}
          {(!revisions.loaded && revisions.busy) || (revisions.isDraining && revisions.revisions.length === 0) ? (
            <RegionSkeleton label={t("loadingRevisionHistory")} rows={2} />
          ) : revisions.revisions.length > 0 || (revisions.loaded && page === 1) ? (
            <>
              <DividerRows kind="log" aria-label={t("internalAuditRevisions")}>
                {(() => {
                  const displayed = revisions.revisions.length > 0 ? revisions.revisions : [audit];
                  const byRev = new Map<number, InternalAudit>();
                  for (const entry of revisions.allRevisions) byRev.set(entry.revision, entry);
                  byRev.set(audit.revision, audit);
                  return displayed.map((rev) => (
                    <InternalAuditRevisionItem
                      key={rev.revision}
                      rev={rev}
                      previous={byRev.get(rev.revision - 1)}
                      findings={findings}
                      formatFramework={formatFramework}
                      controlLabels={controlLabels}
                      scopeEntryLabels={scopeEntryLabels}
                    />
                  ));
                })()}
              </DividerRows>
              {revisions.totalPages > 1 && (
                <Pager
                  label={t("internalAuditRevisionPages")}
                  page={page}
                  pageSize={revisions.pageSize}
                  itemCount={revisions.revisions.length}
                  totalPages={revisions.totalPages}
                  hasMore={revisions.hasMore}
                  isDisabled={revisions.busy}
                  onChange={setPage}
                />
              )}
            </>
          ) : revisions.loaded && page > 1 && revisions.totalCount > 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title={t("noRevisionsOnThisPage")}
              description={t("theRevisionHistoryChangedSinceThisPageWas")}
              actions={<Button label={t("goToFirstPage")} variant="secondary" onClick={() => setPage(1)} />}
            />
          ) : null}
        </ContentStack>
      )}
    </Region>
  );
}

/** Full record page for one internal audit (DESIGN.md pattern 1, 960px column, no bordered panels). */
export default function InternalAuditRecord({
  access,
  auditId,
  pinned,
  rawTab,
  operator,
  overlays,
  listHref,
  onBack,
  onTab,
  onRevise,
  onAddFinding,
  onRaiseNonconformity,
}: {
  access: WorkspaceAccess;
  auditId: string;
  pinned?: PinnedGovernanceRead;
  rawTab: string | null;
  operator: boolean;
  overlays?: ReactNode;
  listHref: string;
  onBack: () => void;
  onTab: (tab: AuditRecordTab) => void;
  onRevise: (detail: InternalAuditDetail) => void;
  onAddFinding: (detail: InternalAuditDetail) => void;
  onRaiseNonconformity: (detail: InternalAuditDetail, finding: InternalAuditFinding) => void;
}) {
  const { t } = useTranslation("audit-review");
  const tab = resolveTab(rawTab);
  const pinnedEngagementId = pinned?.engagementId;
  const isPinned = Boolean(pinned?.revision !== undefined || pinnedEngagementId);
  const canMutate = operator && !isPinned;
  const headingRef = useRef<HTMLHeadingElement>(null);
  const detailQuery = useQuery(internalAuditDetailQuery(access, auditId, pinned));
  const { formatCode: formatFramework } = useFrameworkReferenceLabels(access, operator);

  const detail = detailQuery.data;
  const audit = detail?.audit;
  useRecordTitle(audit?.title);
  const { tabId, panelId } = useTabPanelIds<AuditRecordTab>();

  useEffect(() => {
    if (audit?.id) headingRef.current?.focus();
  }, [audit?.id]);

  const crumbs = (
    <Breadcrumbs label={t("internalAuditNavigation")}>
      <BreadcrumbItem
        href={listHref}
        onClick={(event) => {
          event.preventDefault();
          onBack();
        }}
      >
        {t("internalAudits")}
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{audit?.title ?? t("internalAudit")}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detailQuery.error instanceof ApiError && detailQuery.error.status === 404) {
    return (
      <Page type="record" title={t("internalAudit")} breadcrumbs={crumbs} overlays={overlays}>
        <RecordNotFound title={t("internalAuditNotFound")} back={{ href: listHref, label: t("backToInternalAudits") }} />
      </Page>
    );
  }

  if (!detail || !audit) {
    return detailQuery.isError ? (
      <Page type="record" title={t("internalAudit")} breadcrumbs={crumbs} overlays={overlays}>
        <PageFailure
          kind="load"
          title={t("couldNotLoadInternalAudit")}
          onRetry={() => void detailQuery.refetch()}
        />
      </Page>
    ) : (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          <PageSkeleton kind="record" label={t("loadingInternalAudit")} hasOutcome hasTabs />
        </ContentStack>
      </Page>
    );
  }

  const noticeItems = [
    isPinned ? (
      <InlineRow key="pinned">
        <Text color="secondary">
          {t("pinnedReadOnly", { revision: formatCount(audit.revision) })}
        </Text>
        <Link href={internalAuditHref(audit.id)}>
          {t("viewLatestRevision")}
        </Link>
      </InlineRow>
    ) : null,
    detailQuery.isError ? (
      <PageFailure
        key="refresh"
        kind="refresh"
        title={t("internalAuditCouldNotBeRefreshed")}
        description={t("showingTheLastLoadedRevision")}
        onRetry={() => void detailQuery.refetch()}
      />
    ) : null,
    audit.independenceConflictControlIds.length > 0 ? (
      <Banner
        key="independence"
        status="warning"
        title={t("auditorIndependenceWarningAcknowledged")}
        description={audit.independenceConflictReason ?? undefined}
      />
    ) : null,
  ].filter(Boolean);

  const tabs = (
    <TabList
      role="tablist"
      value={tab}
      onChange={(value) => onTab(value as AuditRecordTab)}
      aria-label={t("internalAuditSections")}
    >
      <Tab id={tabId("overview")} panelId={panelId("overview")} value="overview" label={t("overview")} />
      <Tab id={tabId("findings")} panelId={panelId("findings")} value="findings" label={t("findings")} endContent={<TabCount value={detail.findings.length} />} />
      <Tab id={tabId("history")} panelId={panelId("history")} value="history" label={t("history")} />
    </TabList>
  );

  const showAuditDate = audit.status !== "planned" || Boolean(audit.auditDate);
  const showFieldworkRegion = audit.status !== "planned"
    || Boolean(audit.areasCovered || audit.evidenceReviewed || audit.summary || audit.completedAt);

  const facts = (
    <Facts placement="page">
      <MetadataListItem label={t("auditor")}>
        {audit.auditor ? (
          <Person person={audit.auditor} inline />
        ) : (
          <Text>{audit.auditorName}</Text>
        )}
      </MetadataListItem>
      <MetadataListItem label={t("plannedDate")}>
        {audit.status === "completed" ? (
          <DateText value={audit.plannedDate} />
        ) : (
          <DueText
            date={audit.plannedDate}
            state={audit.overdue ? "overdue" : "none"}
          />
        )}
      </MetadataListItem>
      {showAuditDate && (
        <MetadataListItem label={t("auditDate")}>
          {audit.auditDate ? <DateText value={audit.auditDate} /> : <Text color="secondary">{t("notRecorded")}</Text>}
        </MetadataListItem>
      )}
    </Facts>
  );

  return (
    <Page
      type="record"
      arrivalBack={engagementBackLink(pinnedEngagementId)}
      breadcrumbs={crumbs}
      title={audit.title}
      status={<AuditStatusText status={audit.status} />}
      summary={isPinned
        ? t("auditPinned", { id: audit.id, revision: formatCount(audit.revision) })
        : t("auditRevision", { id: audit.id, revision: formatCount(audit.revision) })}
      isSummaryQuiet
      headingRef={headingRef}
      primaryAction={canMutate && audit.status !== "completed"
        ? <Button label={t("reviseAudit")} variant="primary" onClick={() => onRevise(detail)} />
        : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(tab), labelledBy: tabId(tab) }}
      notice={noticeItems.length > 0 ? <ContentStack>{noticeItems}</ContentStack> : undefined}
      facts={facts}
      plainFacts
      leadFacts={[t("auditor"), t("plannedDate")]}
      overlays={overlays}
    >
      {tab === "overview" && (
        <>
          <InternalAuditOutcome
            audit={audit}
            findings={detail.findings}
            seesActions={operator && !isPinned}
            isPinned={isPinned || !operator}
            onOpenFindings={() => onTab("findings")}
          />
          <Region title={t("programAndIndependence")}>
            <ContentStack>
              {audit.auditorAffiliation && (
                <ProseBlock label={t("auditorAffiliation")}>
                  <Text>{audit.auditorAffiliation}</Text>
                </ProseBlock>
              )}
              <ProseBlock label={t("scope")}>
                <WrittenText as="p">{audit.scope}</WrittenText>
              </ProseBlock>
              <ProseBlock label={t("criteria")}>
                <WrittenText as="p">{audit.criteria}</WrittenText>
              </ProseBlock>
              <ProseBlock label={t("independenceNote")}>
                <WrittenText as="p">{audit.independenceNote}</WrittenText>
              </ProseBlock>
              {audit.independenceConflictControlIds.length > 0 && (
                <ProseBlock label={t("conflictAcknowledgement")}>
                  <TightStack>
                    <WrittenText as="p">{audit.independenceConflictReason ?? ""}</WrittenText>
                    {audit.independenceAcknowledgedBy && audit.independenceAcknowledgedAt && (
                      <InlineFacts>
                        <InlineFact>{personName(audit.independenceAcknowledgedBy)}</InlineFact>
                        <InlineFact><DateText value={audit.independenceAcknowledgedAt} withTime /></InlineFact>
                      </InlineFacts>
                    )}
                  </TightStack>
                </ProseBlock>
              )}
              {audit.frameworkCodes.length > 0 && (
                <ProseBlock label={t("frameworkReferences")}>
                  <Text>{audit.frameworkCodes.map(formatFramework).join(", ")}</Text>
                </ProseBlock>
              )}
              {audit.testingGuardrails && (
                <ProseBlock label={t("safeTestingBoundaries")}>
                  <WrittenText as="p">{audit.testingGuardrails}</WrittenText>
                </ProseBlock>
              )}
            </ContentStack>
          </Region>

          {showFieldworkRegion && (
            <Region title={t("fieldworkRecord")}>
              <ContentStack>
                <ProseBlock label={t("areasCovered")}>
                  {audit.areasCovered
                    ? <WrittenText as="p">{audit.areasCovered}</WrittenText>
                    : <Text color="secondary">{t("notRecordedYet")}</Text>}
                </ProseBlock>
                <ProseBlock label={t("evidenceReviewed")}>
                  {audit.evidenceReviewed
                    ? <WrittenText as="p">{audit.evidenceReviewed}</WrittenText>
                    : <Text color="secondary">{t("notRecordedYet")}</Text>}
                </ProseBlock>
                <ProseBlock label={t("summary")}>
                  {audit.summary
                    ? <WrittenText as="p">{audit.summary}</WrittenText>
                    : <Text color="secondary">{t("noSummaryRecorded")}</Text>}
                </ProseBlock>
                {audit.completedAt && (
                  <ProseBlock label={t("completed")}>
                    <InlineFacts>
                      {audit.completedBy && <InlineFact>{personName(audit.completedBy)}</InlineFact>}
                      <InlineFact><DateText value={audit.completedAt} withTime /></InlineFact>
                    </InlineFacts>
                  </ProseBlock>
                )}
              </ContentStack>
            </Region>
          )}

          <Region title={t("auditedControls")} meta={formatCount(detail.auditedControls.length)}>
            {detail.auditedControls.length === 0 ? (
              <Text color="secondary">{t("noControlsWereLinkedToThisAuditRevision")}</Text>
            ) : (
              <Rows aria-label={t("auditedControls")}>
                {detail.auditedControls.map((control) => (
                  <ListItem
                    key={control.id}
                    label={<Text dir="auto">{control.title}</Text>}
                    description={(
                      <InlineRow>
                        <Person person={control.owner} secondary={t("owner")} inline />
                        {control.independenceConflict && (
                          <Text type="supporting" color="secondary">{t("auditorIsControlOwner")}</Text>
                        )}
                      </InlineRow>
                    )}
                  />
                ))}
              </Rows>
            )}
          </Region>

          {detail.scopeEntries.length > 0 && (
            <Region title={t("programScopeEntries")} meta={formatCount(detail.scopeEntries.length)}>
              <Rows aria-label={t("programScopeEntries")}>
                {detail.scopeEntries.map((entry) => (
                  <ListItem
                    key={entry.id}
                    label={<Text dir="auto">{entry.name}</Text>}
                    description={entry.kind ? (scopeKinds[entry.kind as keyof typeof scopeKinds] ?? entry.kind) : undefined}
                  />
                ))}
              </Rows>
            </Region>
          )}
        </>
      )}

      {tab === "findings" && (
        <Region
          title={t("findings")}
          actions={canMutate
            ? <Button label={t("recordFinding")} variant="secondary" onClick={() => onAddFinding(detail)} />
            : undefined}
        >
          {detail.findings.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title={t("noFindingsRecorded")}
              description={canMutate
                ? t("recordNonconformitiesObservationsOrOpportunitiesForImprovementFrom")
                : t("noFindingsWereRecordedOnTheRevisionsShared")}
            />
          ) : (
            <Rows aria-label={t("auditFindings")}>
              {detail.findings.map((finding) => (
                <ListRow
                  key={finding.id}
                  title={finding.title}
                  status={<FindingGradeText grade={finding.grade} />}
                  meta={(
                    <InlineFacts>
                      <InlineFact>{finding.recordedBy ? personName(finding.recordedBy) : t("recorded")}</InlineFact>
                      <InlineFact><DateText value={finding.recordedAt} withTime /></InlineFact>
                    </InlineFacts>
                  )}
                  body={(
                    <>
                      <WrittenText as="p">{finding.description}</WrittenText>
                      <InlineFacts>
                        <InlineFact>{t("revisionNumber", { revision: formatCount(finding.auditRevision) })}</InlineFact>
                        {finding.clauseRef && <InlineFact>{t("clauseNumber", { ref: finding.clauseRef })}</InlineFact>}
                        {finding.controlTitle && <InlineFact>{finding.controlTitle}</InlineFact>}
                        {finding.nonconformityIds.map((ncId) => (
                          <InlineFact key={ncId}>
                            <Link
                              type="supporting"
                              href={nonconformityHref(ncId, pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined)}
                            >
                              {t("correctiveActionId", { id: ncId })}
                            </Link>
                          </InlineFact>
                        ))}
                      </InlineFacts>
                    </>
                  )}
                  menu={canMutate && finding.nonconformityIds.length === 0 ? (
                    <Button
                      label={t("raiseCorrectiveAction")}
                      variant="ghost"
                      onClick={() => onRaiseNonconformity(detail, finding)}
                    />
                  ) : undefined}
                />
              ))}
            </Rows>
          )}
        </Region>
      )}

      {tab === "history" && (
        <InternalAuditHistory
          key={`${audit.id}:${pinned?.revision ?? ""}:${pinned?.engagementId ?? ""}`}
          access={access}
          audit={audit}
          auditedControls={detail.auditedControls}
          scopeEntries={detail.scopeEntries}
          findings={detail.findings}
          formatFramework={formatFramework}
          pinned={pinned}
          revisionCount={detail.revisionCount}
        />
      )}
    </Page>
  );
}
