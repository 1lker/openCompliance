import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout } from "@astryxdesign/core/Layout";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { scopeKinds } from "../program-scope/transport";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Fact } from "../ui/Fact";
import { PageHeader } from "../ui/PageHeader";
import { Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { RowWithAction } from "../ui/RowWithAction";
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
    <VStack gap={1}>
      <Text type="label" color="secondary">{label}</Text>
      {children}
    </VStack>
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
        <VStack gap={3}>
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
            <VStack gap={2} role="status" aria-busy="true" aria-label="Loading revision history">
              {[0, 1].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
            </VStack>
          ) : revisions.revisions.length > 0 || (revisions.loaded && page === 1) ? (
            <>
              <List aria-label="Internal audit revisions" hasDividers edge="flush">
                {(revisions.revisions.length > 0 ? revisions.revisions : [audit]).map((rev) => (
                  <ListItem
                    key={rev.revision}
                    label={(
                      <HStack gap={2} vAlign="center" wrap="wrap">
                        <Text type="label">Revision {rev.revision}</Text>
                        <AuditStatusText status={rev.status} />
                      </HStack>
                    )}
                    description={(
                      <VStack gap={1}>
                        <Text type="supporting" color="secondary" className="oc-facts-line">
                          <Fact>{rev.revisedBy ? personName(rev.revisedBy) : "Recorded"}</Fact>
                          <Fact><DateText value={rev.revisedAt} withTime /></Fact>
                          <Fact>Planned <DateText value={rev.plannedDate} /></Fact>
                        </Text>
                        {rev.summary && <WrittenText as="p">{rev.summary}</WrittenText>}
                      </VStack>
                    )}
                  />
                ))}
              </List>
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
        </VStack>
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
      <Layout height="auto" contentWidth={960} padding={0}>
        <VStack gap={6} maxWidth={960}>
          {crumbs}
          <EmptyState
            headingLevel={1}
            title="Internal audit not found"
            description="It may not exist or may not be shared with you."
            actions={<Button label="Back to internal audits" variant="secondary" onClick={onBack} />}
          />
        </VStack>
      </Layout>
    );
  }

  if (!detail || !audit) {
    return (
      <Layout height="auto" contentWidth={960} padding={0}>
        <VStack gap={6} maxWidth={960}>
          {crumbs}
          {detailQuery.isError ? (
            <Banner
              status="error"
              role="alert"
              title="Could not load internal audit"
              endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
            />
          ) : (
            <VStack gap={3} role="status" aria-busy="true" aria-label="Loading internal audit">
              <Skeleton height="var(--spacing-8)" width="45%" />
              <Skeleton height="var(--spacing-12)" width="100%" />
              <Skeleton height="var(--spacing-12)" width="100%" />
            </VStack>
          )}
        </VStack>
      </Layout>
    );
  }

  return (
    <Layout height="auto" contentWidth={960} padding={0}>
      <VStack gap={6} maxWidth={960}>
          <VStack gap={3}>
            {crumbs}
            <PageHeader
              title={audit.title}
              description={isPinned
                ? `IA-${audit.id} · Pinned revision ${audit.revision}`
                : `IA-${audit.id} · Revision ${audit.revision}`}
              headingRef={headingRef}
              primaryAction={canMutate && audit.status !== "completed"
                ? <Button label="Revise audit" variant="primary" onClick={() => onRevise(detail)} />
                : undefined}
            />
            {isPinned && (
              <HStack gap={2} vAlign="center" wrap="wrap">
                <Text color="secondary">
                  Viewing pinned revision {audit.revision} in read-only mode.
                </Text>
                <Link href={internalAuditHref(audit.id)} hasUnderline>
                  View latest revision
                </Link>
              </HStack>
            )}
          </VStack>

          {detailQuery.isError && (
            <Banner
              status="warning"
              role="status"
              title="Internal audit could not be refreshed"
              description="Showing the last loaded revision."
              endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
            />
          )}

          {audit.independenceConflictControlIds.length > 0 && (
            <Banner
              status="warning"
              title="Auditor independence warning acknowledged"
              description={audit.independenceConflictReason ?? undefined}
            />
          )}

          <MetadataList
            orientation="vertical"
            columns="multi"
            label={{ position: "top" }}
          >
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
          </MetadataList>

          <TabList
            value={tab}
            onChange={(value) => onTab(value as AuditRecordTab)}
            hasDivider
            aria-label="Internal audit sections"
          >
            <Tab value="overview" label="Overview" />
            <Tab value="findings" label="Findings" endContent={<Text type="supporting">{detail.findings.length}</Text>} />
            <Tab value="history" label="History" endContent={<Text type="supporting">{detail.revisionCount}</Text>} />
          </TabList>

          {tab === "overview" && (
            <VStack gap={6}>
              <Region title="Program and independence">
                <VStack gap={4}>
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
                      <VStack gap={1}>
                        <WrittenText as="p">{audit.independenceConflictReason ?? ""}</WrittenText>
                        {audit.independenceAcknowledgedBy && audit.independenceAcknowledgedAt && (
                          <Text type="supporting" color="secondary" className="oc-facts-line">
                            <Fact>{personName(audit.independenceAcknowledgedBy)}</Fact>
                            <Fact><DateText value={audit.independenceAcknowledgedAt} withTime /></Fact>
                          </Text>
                        )}
                      </VStack>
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
                </VStack>
              </Region>

              <Divider />

              <Region title="Fieldwork record">
                <VStack gap={4}>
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
                      <Text type="supporting" color="secondary" className="oc-facts-line">
                        {audit.completedBy && <Fact>{personName(audit.completedBy)}</Fact>}
                        <Fact><DateText value={audit.completedAt} withTime /></Fact>
                      </Text>
                    </ProseBlock>
                  )}
                </VStack>
              </Region>

              <Divider />

              <Region title="Audited controls" meta={`${detail.auditedControls.length}`}>
                {detail.auditedControls.length === 0 ? (
                  <Text color="secondary">No controls were linked to this audit revision.</Text>
                ) : (
                  <List aria-label="Audited controls" hasDividers edge="flush">
                    {detail.auditedControls.map((control) => (
                      <ListItem
                        key={control.id}
                        label={control.title}
                        description={(
                          <HStack gap={3} vAlign="center" wrap="wrap">
                            <Person person={control.owner} secondary="Owner" inline />
                            {control.independenceConflict && (
                              <Text type="supporting" color="secondary">Auditor is control owner</Text>
                            )}
                          </HStack>
                        )}
                      />
                    ))}
                  </List>
                )}
              </Region>

              {detail.scopeEntries.length > 0 && (
                <>
                  <Divider />
                  <Region title="Program scope entries" meta={`${detail.scopeEntries.length}`}>
                    <List aria-label="Program scope entries" hasDividers edge="flush">
                      {detail.scopeEntries.map((entry) => (
                        <ListItem
                          key={entry.id}
                          label={entry.name}
                          description={entry.kind ? (scopeKinds[entry.kind as keyof typeof scopeKinds] ?? entry.kind) : undefined}
                        />
                      ))}
                    </List>
                  </Region>
                </>
              )}
            </VStack>
          )}

          {tab === "findings" && (
            <ActionRegion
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
                <List aria-label="Audit findings" hasDividers edge="flush">
                  {detail.findings.map((finding) => (
                    <ListItem
                      key={finding.id}
                      label={(
                        <RowWithAction
                          summary={(
                            <VStack gap={1}>
                              <HStack gap={2} vAlign="center" wrap="wrap">
                                <Text type="label">{finding.title}</Text>
                                <FindingGradeText grade={finding.grade} />
                              </HStack>
                              <Text type="supporting" color="secondary" className="oc-facts-line">
                                <Fact>{finding.recordedBy ? personName(finding.recordedBy) : "Recorded"}</Fact>
                                <Fact><DateText value={finding.recordedAt} withTime /></Fact>
                                <Fact>Revision {finding.auditRevision}</Fact>
                              </Text>
                              {(finding.clauseRef || finding.controlTitle) && (
                                <Text type="supporting" color="secondary" className="oc-facts-line">
                                  {finding.clauseRef && <Fact>Clause {finding.clauseRef}</Fact>}
                                  {finding.controlTitle && <Fact>{finding.controlTitle}</Fact>}
                                </Text>
                              )}
                              <WrittenText as="p">{finding.description}</WrittenText>
                            </VStack>
                          )}
                          action={finding.nonconformityIds.length > 0 ? (
                            <HStack gap={2} vAlign="center" wrap="wrap">
                              {finding.nonconformityIds.map((ncId) => (
                                <Link
                                  key={ncId}
                                  href={nonconformityHref(ncId, pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined)}
                                  hasUnderline
                                >
                                  {finding.nonconformityIds.length === 1 ? "View corrective action" : `NC-${ncId}`}
                                </Link>
                              ))}
                            </HStack>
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
                </List>
              )}
            </ActionRegion>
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
      </VStack>
    </Layout>
  );
}
