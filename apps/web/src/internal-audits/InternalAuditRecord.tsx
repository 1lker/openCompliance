import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { listControls } from "../controls/transport";
import { listScopeEntries, scopeKinds } from "../program-scope/transport";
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
import { governanceHref, internalAuditHref, nonconformityHref, type AuditRecordTab } from "./route";
import { AuditStatusText, FindingGradeText } from "./StatusBadges";
import { listInternalAuditRevisions } from "./transport";
import type { InternalAudit, InternalAuditDetail, InternalAuditFinding, PinnedGovernanceRead } from "./types";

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
    (before: string | null, signal: AbortSignal) => listScopeEntries(access, before, signal),
    [access],
  );
  const controlsLookup = useEveryGovernanceRecord(
    governanceKeys.selectorControls(access),
    readControls,
    needsControlLookup,
  );
  const scopeEntriesLookup = useEveryGovernanceRecord(
    governanceKeys.selectorScopeEntries(access),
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
    <Region title="Revision history">
      {revisions.status === "unavailable" ? (
        <PageFailure kind="denied" title="Revision history is not available" />
      ) : (
        <ContentStack>
          {revisions.status === "error" && (
            <PageFailure
              kind={revisions.loaded ? "refresh" : "load"}
              announcement="alert"
              title="Could not load revision history"
              description={revisions.loaded ? "Showing loaded revisions." : undefined}
              onRetry={revisions.retry}
            />
          )}
          {(!revisions.loaded && revisions.busy) || (revisions.isDraining && revisions.revisions.length === 0) ? (
            <RegionSkeleton label="Loading revision history" rows={2} />
          ) : revisions.revisions.length > 0 || (revisions.loaded && page === 1) ? (
            <>
              <Rows kind="log" aria-label="Internal audit revisions">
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
              </Rows>
              {revisions.totalPages > 1 && (
                <Pagination
                  label="Internal audit revision pages"
                  page={page}
                  totalPages={revisions.totalPages}
                  isDisabled={revisions.busy}
                  onChange={setPage}
                />
              )}
            </>
          ) : revisions.loaded && page > 1 && revisions.totalCount > 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No revisions on this page"
              description="The revision history changed since this page was read."
              actions={<Button label="Go to first page" variant="secondary" onClick={() => setPage(1)} />}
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
  onBack: () => void;
  onTab: (tab: AuditRecordTab) => void;
  onRevise: (detail: InternalAuditDetail) => void;
  onAddFinding: (detail: InternalAuditDetail) => void;
  onRaiseNonconformity: (detail: InternalAuditDetail, finding: InternalAuditFinding) => void;
}) {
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

  const listHref = governanceHref({ section: "audits" });
  const crumbs = (
    <Breadcrumbs label="Internal audit navigation">
      <BreadcrumbItem
        href={listHref}
        onClick={(event) => {
          event.preventDefault();
          onBack();
        }}
      >
        Internal audits
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{audit?.title ?? "Internal audit"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detailQuery.error instanceof ApiError && detailQuery.error.status === 404) {
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          <EmptyState
            headingLevel={1}
            title="Internal audit not found"
            description="It may not exist or may not be shared with you."
            actions={<Button label="Back to internal audits" variant="secondary" onClick={onBack} />}
          />
        </ContentStack>
      </Page>
    );
  }

  if (!detail || !audit) {
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          {detailQuery.isError ? (
            <PageFailure
              kind="load"
              title="Could not load internal audit"
              onRetry={() => void detailQuery.refetch()}
            />
          ) : (
            <PageSkeleton kind="record" label="Loading internal audit" />
          )}
        </ContentStack>
      </Page>
    );
  }

  const noticeItems = [
    isPinned ? (
      <InlineRow key="pinned">
        <Text color="secondary">
          Viewing pinned revision {audit.revision} in read-only mode.
        </Text>
        <Link href={internalAuditHref(audit.id)}>
          View latest revision
        </Link>
      </InlineRow>
    ) : null,
    detailQuery.isError ? (
      <PageFailure
        key="refresh"
        kind="refresh"
        title="Internal audit could not be refreshed"
        description="Showing the last loaded revision."
        onRetry={() => void detailQuery.refetch()}
      />
    ) : null,
    audit.independenceConflictControlIds.length > 0 ? (
      <Banner
        key="independence"
        status="warning"
        title="Auditor independence warning acknowledged"
        description={audit.independenceConflictReason ?? undefined}
      />
    ) : null,
  ].filter(Boolean);

  const tabs = (
    <TabList
      role="tablist"
      value={tab}
      onChange={(value) => onTab(value as AuditRecordTab)}
      aria-label="Internal audit sections"
    >
      <Tab id={tabId("overview")} panelId={panelId("overview")} value="overview" label="Overview" />
      <Tab id={tabId("findings")} panelId={panelId("findings")} value="findings" label="Findings" endContent={<Text type="supporting">{detail.findings.length}</Text>} />
      <Tab id={tabId("history")} panelId={panelId("history")} value="history" label="History" endContent={<Text type="supporting">{detail.revisionCount}</Text>} />
    </TabList>
  );

  const showAuditDate = audit.status !== "planned" || Boolean(audit.auditDate);
  const showFieldworkRegion = audit.status !== "planned"
    || Boolean(audit.areasCovered || audit.evidenceReviewed || audit.summary || audit.completedAt);

  const facts = (
    <Facts placement="page">
      <MetadataListItem label="Auditor">
        {audit.auditor ? (
          <Person person={audit.auditor} inline />
        ) : (
          <Text>{audit.auditorName}</Text>
        )}
      </MetadataListItem>
      <MetadataListItem label="Planned date">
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
        <MetadataListItem label="Audit date">
          {audit.auditDate ? <DateText value={audit.auditDate} /> : <Text color="secondary">Not recorded</Text>}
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
      description={isPinned
        ? `IA-${audit.id} · Pinned revision ${audit.revision}`
        : `IA-${audit.id} · Revision ${audit.revision}`}
      headingRef={headingRef}
      primaryAction={canMutate && audit.status !== "completed"
        ? <Button label="Revise audit" variant="primary" onClick={() => onRevise(detail)} />
        : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(tab), labelledBy: tabId(tab) }}
      notice={noticeItems.length > 0 ? <ContentStack>{noticeItems}</ContentStack> : undefined}
      facts={tab === "overview" ? facts : undefined}
      factsOnTab
      overlays={overlays}
    >
      {tab === "overview" && (
        <>
          <Region title="Program and independence">
            <ContentStack>
              {audit.auditorAffiliation && (
                <ProseBlock label="Auditor affiliation">
                  <Text>{audit.auditorAffiliation}</Text>
                </ProseBlock>
              )}
              <ProseBlock label="Scope">
                <WrittenText as="p">{audit.scope}</WrittenText>
              </ProseBlock>
              <ProseBlock label="Criteria">
                <WrittenText as="p">{audit.criteria}</WrittenText>
              </ProseBlock>
              <ProseBlock label="Independence note">
                <WrittenText as="p">{audit.independenceNote}</WrittenText>
              </ProseBlock>
              {audit.independenceConflictControlIds.length > 0 && (
                <ProseBlock label="Conflict acknowledgement">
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
                <ProseBlock label="Framework references">
                  <Text>{audit.frameworkCodes.map(formatFramework).join(", ")}</Text>
                </ProseBlock>
              )}
              {audit.testingGuardrails && (
                <ProseBlock label="Safe testing boundaries">
                  <WrittenText as="p">{audit.testingGuardrails}</WrittenText>
                </ProseBlock>
              )}
            </ContentStack>
          </Region>

          {showFieldworkRegion && (
            <Region title="Fieldwork record">
              <ContentStack>
                <ProseBlock label="Areas covered">
                  {audit.areasCovered
                    ? <WrittenText as="p">{audit.areasCovered}</WrittenText>
                    : <Text color="secondary">Not recorded yet</Text>}
                </ProseBlock>
                <ProseBlock label="Evidence reviewed">
                  {audit.evidenceReviewed
                    ? <WrittenText as="p">{audit.evidenceReviewed}</WrittenText>
                    : <Text color="secondary">Not recorded yet</Text>}
                </ProseBlock>
                <ProseBlock label="Summary">
                  {audit.summary
                    ? <WrittenText as="p">{audit.summary}</WrittenText>
                    : <Text color="secondary">No summary recorded</Text>}
                </ProseBlock>
                {audit.completedAt && (
                  <ProseBlock label="Completed">
                    <InlineFacts>
                      {audit.completedBy && <InlineFact>{personName(audit.completedBy)}</InlineFact>}
                      <InlineFact><DateText value={audit.completedAt} withTime /></InlineFact>
                    </InlineFacts>
                  </ProseBlock>
                )}
              </ContentStack>
            </Region>
          )}

          <Region title="Audited controls" meta={`${detail.auditedControls.length}`}>
            {detail.auditedControls.length === 0 ? (
              <Text color="secondary">No controls were linked to this audit revision.</Text>
            ) : (
              <Rows aria-label="Audited controls">
                {detail.auditedControls.map((control) => (
                  <ListItem
                    key={control.id}
                    label={control.title}
                    description={(
                      <InlineRow>
                        <Person person={control.owner} secondary="Owner" inline />
                        {control.independenceConflict && (
                          <Text type="supporting" color="secondary">Auditor is control owner</Text>
                        )}
                      </InlineRow>
                    )}
                  />
                ))}
              </Rows>
            )}
          </Region>

          {detail.scopeEntries.length > 0 && (
            <Region title="Program scope entries" meta={`${detail.scopeEntries.length}`}>
              <Rows aria-label="Program scope entries">
                {detail.scopeEntries.map((entry) => (
                  <ListItem
                    key={entry.id}
                    label={entry.name}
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
          title="Findings"
          actions={canMutate
            ? <Button label="Record finding" variant="secondary" onClick={() => onAddFinding(detail)} />
            : undefined}
        >
          {detail.findings.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No findings recorded"
              description={canMutate
                ? "Record nonconformities, observations, or opportunities for improvement from this audit."
                : "No findings were recorded on the revisions shared with you."}
            />
          ) : (
            <Rows aria-label="Audit findings">
              {detail.findings.map((finding) => (
                <ListRow
                  key={finding.id}
                  title={finding.title}
                  status={<FindingGradeText grade={finding.grade} />}
                  meta={(
                    <InlineFacts>
                      <InlineFact>{finding.recordedBy ? personName(finding.recordedBy) : "Recorded"}</InlineFact>
                      <InlineFact><DateText value={finding.recordedAt} withTime /></InlineFact>
                    </InlineFacts>
                  )}
                  body={(
                    <>
                      <WrittenText as="p">{finding.description}</WrittenText>
                      <InlineFacts>
                        <InlineFact>Revision {finding.auditRevision}</InlineFact>
                        {finding.clauseRef && <InlineFact>Clause {finding.clauseRef}</InlineFact>}
                        {finding.controlTitle && <InlineFact>{finding.controlTitle}</InlineFact>}
                        {finding.nonconformityIds.map((ncId) => (
                          <InlineFact key={ncId}>
                            <Link
                              type="supporting"
                              href={nonconformityHref(ncId, pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined)}
                            >
                              Corrective action NC-{ncId}
                            </Link>
                          </InlineFact>
                        ))}
                      </InlineFacts>
                    </>
                  )}
                  menu={canMutate && finding.nonconformityIds.length === 0 ? (
                    <Button
                      label="Raise corrective action"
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
