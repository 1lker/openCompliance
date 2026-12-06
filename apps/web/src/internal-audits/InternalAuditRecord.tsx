import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { scopeKinds } from "../program-scope/transport";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Fact } from "../ui/Fact";
import { PageHeader } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { RowWithAction } from "../ui/RowWithAction";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { internalAuditDetailQuery, internalAuditRevisionsQuery } from "./queries";
import { governanceHref, nonconformityHref, type AuditRecordTab } from "./route";
import { AuditStatusText, FindingGradeText } from "./StatusBadges";
import type { InternalAuditDetail, InternalAuditFinding } from "./types";

const TABS: readonly AuditRecordTab[] = ["overview", "findings", "history"];

function resolveTab(raw: string | null): AuditRecordTab {
  return TABS.includes(raw as AuditRecordTab) ? (raw as AuditRecordTab) : "overview";
}

/** Full record page for one internal audit (DESIGN.md pattern 1 + DESIGN-GATE #1, #2, #4, #5). */
export default function InternalAuditRecord({
  access,
  auditId,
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
  const headingRef = useRef<HTMLHeadingElement>(null);
  const detailQuery = useQuery(internalAuditDetailQuery(access, auditId));
  const revisionsQuery = useQuery(internalAuditRevisionsQuery(access, auditId, tab === "history"));

  useEffect(() => {
    const err = detailQuery.error ?? revisionsQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [detailQuery.error, revisionsQuery.error, onAccessChange]);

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
      <VStack gap={4}>
        {crumbs}
        <EmptyState
          headingLevel={1}
          title="Internal audit not found"
          description="It may not exist or may not be shared with you."
          actions={<Button label="Back to internal audits" variant="secondary" onClick={onBack} />}
        />
      </VStack>
    );
  }

  if (!detail || !audit) {
    return (
      <VStack gap={4}>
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
    );
  }

  return (
    <VStack gap={5}>
      {crumbs}
      <PageHeader
        title={audit.title}
        description={`IA-${audit.id} · Revision ${audit.revision}`}
        headingRef={headingRef}
        primaryAction={operator
          ? <Button label="Revise audit" variant="primary" onClick={() => onRevise(detail)} />
          : undefined}
      />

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

      <Panel>
        <MetadataList orientation="horizontal" columns="multi">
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
      </Panel>

      <TabList value={tab} onChange={(value) => onTab(value as AuditRecordTab)} hasDivider aria-label="Internal audit sections">
        <Tab value="overview" label="Overview" />
        <Tab value="findings" label="Findings" endContent={<Text type="supporting">{detail.findings.length}</Text>} />
        <Tab value="history" label="History" endContent={<Text type="supporting">{detail.revisionCount}</Text>} />
      </TabList>

      {tab === "overview" && (
        <VStack gap={5}>
          <Region title="Programme and independence">
            <Panel>
              <MetadataList>
                <MetadataListItem label="Scope">
                  <WrittenText as="p">{audit.scope}</WrittenText>
                </MetadataListItem>
                <MetadataListItem label="Criteria">
                  <WrittenText as="p">{audit.criteria}</WrittenText>
                </MetadataListItem>
                <MetadataListItem label="Independence note">
                  <WrittenText as="p">{audit.independenceNote}</WrittenText>
                </MetadataListItem>
                {audit.independenceConflictControlIds.length > 0 && (
                  <MetadataListItem label="Conflict acknowledgement">
                    <VStack gap={1}>
                      <WrittenText as="p">{audit.independenceConflictReason ?? ""}</WrittenText>
                      {audit.independenceAcknowledgedBy && audit.independenceAcknowledgedAt && (
                        <Text type="supporting" color="secondary" className="oc-facts-line">
                          <Fact>{audit.independenceAcknowledgedBy.displayName}</Fact>
                          <Fact><DateText value={audit.independenceAcknowledgedAt} withTime /></Fact>
                        </Text>
                      )}
                    </VStack>
                  </MetadataListItem>
                )}
                {audit.frameworkCodes.length > 0 && (
                  <MetadataListItem label="Framework references">
                    <Text>{audit.frameworkCodes.join(", ")}</Text>
                  </MetadataListItem>
                )}
                {audit.testingGuardrails && (
                  <MetadataListItem label="Safe testing boundaries">
                    <WrittenText as="p">{audit.testingGuardrails}</WrittenText>
                  </MetadataListItem>
                )}
              </MetadataList>
            </Panel>
          </Region>

          <Region title="Fieldwork record">
            <Panel>
              <MetadataList>
                <MetadataListItem label="Areas covered">
                  {audit.areasCovered ? <WrittenText as="p">{audit.areasCovered}</WrittenText> : <Text color="secondary">Not recorded yet</Text>}
                </MetadataListItem>
                <MetadataListItem label="Evidence reviewed">
                  {audit.evidenceReviewed ? <WrittenText as="p">{audit.evidenceReviewed}</WrittenText> : <Text color="secondary">Not recorded yet</Text>}
                </MetadataListItem>
                <MetadataListItem label="Summary">
                  {audit.summary ? <WrittenText as="p">{audit.summary}</WrittenText> : <Text color="secondary">No summary recorded</Text>}
                </MetadataListItem>
                {audit.completedAt && (
                  <MetadataListItem label="Completed">
                    <Text type="supporting" color="secondary" className="oc-facts-line">
                      {audit.completedBy && <Fact>{audit.completedBy.displayName}</Fact>}
                      <Fact><DateText value={audit.completedAt} withTime /></Fact>
                    </Text>
                  </MetadataListItem>
                )}
              </MetadataList>
            </Panel>
          </Region>

          <Region title="Audited controls" meta={`${detail.auditedControls.length}`}>
            {detail.auditedControls.length === 0 ? (
              <Text color="secondary">No controls were linked to this audit revision.</Text>
            ) : (
              <Panel layout="padded">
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
              </Panel>
            )}
          </Region>

          {detail.scopeEntries.length > 0 && (
            <Region title="Program scope entries" meta={`${detail.scopeEntries.length}`}>
              <Panel layout="padded">
                <List aria-label="Program scope entries" hasDividers edge="flush">
                  {detail.scopeEntries.map((entry) => (
                    <ListItem
                      key={entry.id}
                      label={entry.name}
                      description={entry.kind ? (scopeKinds[entry.kind as keyof typeof scopeKinds] ?? entry.kind) : undefined}
                    />
                  ))}
                </List>
              </Panel>
            </Region>
          )}
        </VStack>
      )}

      {tab === "findings" && (
        <ActionRegion
          title="Findings"
          meta={`${detail.findings.length}`}
          actions={operator
            ? <Button label="Record finding" variant="secondary" onClick={() => onAddFinding(detail)} />
            : undefined}
        >
          {detail.findings.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No findings recorded"
              description={operator
                ? "Record nonconformities, observations, or opportunities for improvement from this audit."
                : "No findings were recorded on the revisions shared with you."}
              actions={operator
                ? <Button label="Record finding" variant="secondary" onClick={() => onAddFinding(detail)} />
                : undefined}
            />
          ) : (
            <Panel layout="padded">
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
                              <Fact>{finding.recordedBy?.displayName ?? "Recorded"}</Fact>
                              <Fact><DateText value={finding.recordedAt} withTime /></Fact>
                              <Fact>Revision {finding.auditRevision}</Fact>
                              {finding.clauseRef && <Fact>Clause {finding.clauseRef}</Fact>}
                              {finding.controlTitle && <Fact>{finding.controlTitle}</Fact>}
                            </Text>
                            <WrittenText as="p">{finding.description}</WrittenText>
                          </VStack>
                        )}
                        action={finding.nonconformityId ? (
                          <Link href={nonconformityHref(finding.nonconformityId)} hasUnderline>
                            View corrective action
                          </Link>
                        ) : operator ? (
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
            </Panel>
          )}
        </ActionRegion>
      )}

      {tab === "history" && (
        <Region title="Revision history" meta={`${detail.revisionCount}`}>
          {revisionsQuery.isLoading ? (
            <VStack gap={2} role="status" aria-busy="true" aria-label="Loading revision history">
              {[0, 1].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
            </VStack>
          ) : revisionsQuery.isError ? (
            <Banner
              status="error"
              role="alert"
              title="Could not load revision history"
              endContent={<Button label="Retry" variant="secondary" onClick={() => void revisionsQuery.refetch()} />}
            />
          ) : (
            <Panel layout="padded">
              <List aria-label="Internal audit revisions" hasDividers edge="flush">
                {(revisionsQuery.data?.revisions ?? [audit]).map((rev) => (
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
                          <Fact>{rev.revisedBy?.displayName ?? "Recorded"}</Fact>
                          <Fact><DateText value={rev.revisedAt} withTime /></Fact>
                          <Fact>Planned <DateText value={rev.plannedDate} /></Fact>
                        </Text>
                        {rev.summary && <WrittenText as="p">{rev.summary}</WrittenText>}
                      </VStack>
                    )}
                  />
                ))}
              </List>
            </Panel>
          )}
        </Region>
      )}
    </VStack>
  );
}
