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
import { scopeKinds } from "../program-scope/transport";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  Page,
  Rows,
  TightStack,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { RowWithAction } from "../ui/RowWithAction";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { governanceKeys, internalAuditDetailQuery, useGovernanceRevisionHistory } from "./queries";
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
  pinned,
  revisionCount,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  audit: InternalAudit;
  pinned?: PinnedGovernanceRead;
  revisionCount: number;
  onAccessChange: (error?: ApiError) => void;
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
    onAccessChange,
  });

  return (
    <Region title="Revision history" meta={`${revisionCount}`}>
      {revisions.status === "unavailable" ? (
        <Banner status="warning" role="alert" title="Revision history is not available" />
      ) : (
        <ContentStack>
          {revisions.status === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Could not load revision history"
              description={revisions.loaded ? "Showing loaded revisions." : undefined}
              endContent={<Button label="Retry" variant="secondary" onClick={revisions.retry} />}
            />
          )}
          {(!revisions.loaded && revisions.busy) || (revisions.isDraining && revisions.revisions.length === 0) ? (
            <RegionSkeleton label="Loading revision history" rows={2} />
          ) : revisions.revisions.length > 0 || (revisions.loaded && page === 1) ? (
            <>
              <Rows kind="log" aria-label="Internal audit revisions">
                {(revisions.revisions.length > 0 ? revisions.revisions : [audit]).map((rev) => (
                  <ListItem
                    key={rev.revision}
                    label={(
                      <InlineRow>
                        <Text type="label">Revision {rev.revision}</Text>
                        <AuditStatusText status={rev.status} />
                      </InlineRow>
                    )}
                    description={(
                      <TightStack>
                        <InlineFacts>
                          <InlineFact>{rev.revisedBy ? personName(rev.revisedBy) : "Recorded"}</InlineFact>
                          <InlineFact><DateText value={rev.revisedAt} withTime /></InlineFact>
                          <InlineFact>Planned <DateText value={rev.plannedDate} /></InlineFact>
                        </InlineFacts>
                        {rev.summary && <WrittenText as="p">{rev.summary}</WrittenText>}
                      </TightStack>
                    )}
                  />
                ))}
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
  onAccessChange,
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
  onAccessChange: (error?: ApiError) => void;
}) {
  const tab = resolveTab(rawTab);
  const pinnedEngagementId = pinned?.engagementId;
  const isPinned = Boolean(pinned?.revision !== undefined || pinnedEngagementId);
  const canMutate = operator && !isPinned;
  const headingRef = useRef<HTMLHeadingElement>(null);
  const detailQuery = useQuery(internalAuditDetailQuery(access, auditId, pinned));

  useEffect(() => {
    const err = detailQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [detailQuery.error, onAccessChange]);

  const detail = detailQuery.data;
  const audit = detail?.audit;
  useRecordTitle(audit?.title);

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
            <Banner
              status="error"
              role="alert"
              title="Could not load internal audit"
              endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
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
        <Link href={internalAuditHref(audit.id)} hasUnderline>
          View latest revision
        </Link>
      </InlineRow>
    ) : null,
    detailQuery.isError ? (
      <Banner
        key="refresh"
        status="warning"
        role="status"
        title="Internal audit could not be refreshed"
        description="Showing the last loaded revision."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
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
      value={tab}
      onChange={(value) => onTab(value as AuditRecordTab)}
      aria-label="Internal audit sections"
    >
      <Tab value="overview" label="Overview" />
      <Tab value="findings" label="Findings" endContent={<Text type="supporting">{detail.findings.length}</Text>} />
      <Tab value="history" label="History" endContent={<Text type="supporting">{detail.revisionCount}</Text>} />
    </TabList>
  );

  const facts = (
    <Facts placement="page">
      <MetadataListItem label="Status">
        <AuditStatusText status={audit.status} />
      </MetadataListItem>
      <MetadataListItem label="Auditor">
        {audit.auditor ? (
          <Person person={audit.auditor} secondary={audit.auditorAffiliation ?? undefined} inline />
        ) : (
          <Text>
            {audit.auditorName}
            {audit.auditorAffiliation ? ` · ${audit.auditorAffiliation}` : ""}
          </Text>
        )}
      </MetadataListItem>
      <MetadataListItem label="Planned date">
        <DueText
          date={audit.plannedDate}
          state={audit.status !== "completed" && audit.overdue ? "overdue" : "none"}
        />
      </MetadataListItem>
      <MetadataListItem label="Audit date">
        {audit.auditDate ? <DateText value={audit.auditDate} /> : <Text color="secondary">Not recorded</Text>}
      </MetadataListItem>
      <MetadataListItem label="Findings">
        <Text hasTabularNumbers>{detail.findings.length}</Text>
      </MetadataListItem>
    </Facts>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title={audit.title}
      description={isPinned
        ? `IA-${audit.id} · Pinned revision ${audit.revision}`
        : `IA-${audit.id} · Revision ${audit.revision}`}
      headingRef={headingRef}
      primaryAction={canMutate && audit.status !== "completed"
        ? <Button label="Revise audit" variant="primary" onClick={() => onRevise(detail)} />
        : undefined}
      tabs={tabs}
      notice={noticeItems.length > 0 ? <ContentStack>{noticeItems}</ContentStack> : undefined}
      facts={facts}
      overlays={overlays}
    >
      {tab === "overview" && (
        <>
          <Region title="Program and independence">
            <ContentStack>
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
                  <Text>{audit.frameworkCodes.join(", ")}</Text>
                </ProseBlock>
              )}
              {audit.testingGuardrails && (
                <ProseBlock label="Safe testing boundaries">
                  <WrittenText as="p">{audit.testingGuardrails}</WrittenText>
                </ProseBlock>
              )}
            </ContentStack>
          </Region>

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
          meta={`${detail.findings.length}`}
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
                <ListItem
                  key={finding.id}
                  label={(
                    <RowWithAction
                      summary={(
                        <TightStack>
                          <InlineRow>
                            <Text type="label">{finding.title}</Text>
                            <FindingGradeText grade={finding.grade} />
                          </InlineRow>
                          <InlineFacts>
                            <InlineFact>{finding.recordedBy ? personName(finding.recordedBy) : "Recorded"}</InlineFact>
                            <InlineFact><DateText value={finding.recordedAt} withTime /></InlineFact>
                            <InlineFact>Revision {finding.auditRevision}</InlineFact>
                          </InlineFacts>
                          {(finding.clauseRef || finding.controlTitle) && (
                            <InlineFacts>
                              {finding.clauseRef && <InlineFact>Clause {finding.clauseRef}</InlineFact>}
                              {finding.controlTitle && <InlineFact>{finding.controlTitle}</InlineFact>}
                            </InlineFacts>
                          )}
                          <WrittenText as="p">{finding.description}</WrittenText>
                        </TightStack>
                      )}
                      action={finding.nonconformityIds.length > 0 ? (
                        <InlineRow>
                          {finding.nonconformityIds.map((ncId) => (
                            <Link
                              key={ncId}
                              href={nonconformityHref(ncId, pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined)}
                              hasUnderline
                            >
                              {finding.nonconformityIds.length === 1 ? "View corrective action" : `NC-${ncId}`}
                            </Link>
                          ))}
                        </InlineRow>
                      ) : canMutate ? (
                        <Button
                          label="Raise nonconformity"
                          variant="ghost"
                          size="sm"
                          onClick={() => onRaiseNonconformity(detail, finding)}
                        />
                      ) : undefined}
                    />
                  )}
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
          pinned={pinned}
          revisionCount={detail.revisionCount}
          onAccessChange={onAccessChange}
        />
      )}
    </Page>
  );
}
