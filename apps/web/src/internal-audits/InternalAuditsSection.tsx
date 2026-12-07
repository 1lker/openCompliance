import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { AUDIT_STATUS_LABELS } from "./constants";
import { governanceKeys, internalAuditDetailQuery, useGovernancePagedList } from "./queries";
import { governanceHref, internalAuditHref, type GovernanceRoute } from "./route";
import { AuditStatusText } from "./StatusBadges";
import { listInternalAudits } from "./transport";
import type { InternalAudit, InternalAuditStatus } from "./types";

const STATUS_OPTIONS = (Object.keys(AUDIT_STATUS_LABELS) as InternalAuditStatus[]).map((value) => ({
  value,
  label: AUDIT_STATUS_LABELS[value],
}));

function matchesAudit(audit: InternalAudit, term: string): boolean {
  const auditorText = audit.auditor ? personName(audit.auditor) : audit.auditorName;
  return audit.title.toLowerCase().includes(term)
    || auditorText.toLowerCase().includes(term)
    || audit.scope.toLowerCase().includes(term);
}

function AuditPeek({
  access,
  auditId,
  operator,
  onClose,
  onOpenFull,
  onRevise,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  auditId: string;
  operator: boolean;
  onClose: () => void;
  onOpenFull: (id: string) => void;
  onRevise: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const detailQuery = useQuery(internalAuditDetailQuery(access, auditId));
  useEffect(() => {
    const err = detailQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [detailQuery.error, onAccessChange]);

  const detail = detailQuery.data;
  const audit = detail?.audit;
  const fullHref = internalAuditHref(auditId);

  return (
    <InfoDrawer
      title={audit?.title ?? "Internal audit"}
      subtitle={audit ? `IA-${audit.id} · Revision ${audit.revision}` : undefined}
      isOpen
      onClose={onClose}
      footer={audit ? (
        <>
          <Button
            label="Open full record"
            variant="secondary"
            href={fullHref}
            onClick={(event) => {
              event.preventDefault();
              onOpenFull(audit.id);
            }}
          />
          {operator && audit.status !== "completed" && (
            <Button label="Revise audit" variant="primary" onClick={() => onRevise(audit.id)} />
          )}
        </>
      ) : undefined}
    >
      {detailQuery.isLoading && !detail ? (
        <VStack gap={3} role="status" aria-busy="true" aria-label="Loading internal audit">
          <Skeleton height="var(--spacing-6)" width="60%" />
          <Skeleton height="var(--spacing-10)" width="100%" />
          <Skeleton height="var(--spacing-12)" width="100%" />
        </VStack>
      ) : detailQuery.isError && !detail ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load internal audit"
          description="It may not exist or may not be shared with you."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
        />
      ) : detail && audit ? (
        <VStack gap={4}>
          <AuditStatusText status={audit.status} />
          {audit.independenceConflictControlIds.length > 0 && (
            <Banner
              status="warning"
              title="Independence warning acknowledged"
              description={audit.independenceConflictReason ?? undefined}
            />
          )}
          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="Auditor">
              {audit.auditor ? <Person person={audit.auditor} inline /> : <Text>{audit.auditorName}</Text>}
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
            <MetadataListItem label="Audited controls">
              <Text hasTabularNumbers>{detail.auditedControls.length}</Text>
            </MetadataListItem>
          </MetadataList>
          <Divider />
          <VStack gap={1}>
            <Heading level={3} accessibilityLevel={2}>Scope</Heading>
            <WrittenText as="p">{audit.scope}</WrittenText>
          </VStack>
          <VStack gap={1}>
            <Heading level={3} accessibilityLevel={2}>Criteria</Heading>
            <WrittenText as="p">{audit.criteria}</WrittenText>
          </VStack>
          <Divider />
          <VStack gap={1}>
            <Link href={internalAuditHref(audit.id, "overview")} onClick={(event) => { event.preventDefault(); onOpenFull(audit.id); }}>
              Overview · {detail.auditedControls.length} controls
            </Link>
            <Link href={internalAuditHref(audit.id, "findings")}>
              Findings · {detail.findings.length}
            </Link>
            <Link href={internalAuditHref(audit.id, "history")}>
              History · {detail.revisionCount} {detail.revisionCount === 1 ? "revision" : "revisions"}
            </Link>
          </VStack>
        </VStack>
      ) : null}
    </InfoDrawer>
  );
}

/** Internal audits register table + peek (DESIGN.md pattern 1). */
export default function InternalAuditsSection({
  access,
  route,
  operator,
  onNavigate,
  onPlanAudit,
  onReviseAudit,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: GovernanceRoute;
  operator: boolean;
  onNavigate: (next: Partial<GovernanceRoute>, replace?: boolean) => void;
  onPlanAudit: () => void;
  onReviseAudit: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const queryKey = useMemo(() => governanceKeys.auditList(access, route.status), [access, route.status]);
  const readPage = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listInternalAudits(access, { status: route.status, before }, signal).then((page) => ({
        items: page.audits,
        nextBefore: page.nextBefore,
        total: page.total,
      })),
    [access, route.status],
  );
  const list = useGovernancePagedList({
    queryKey,
    readPage,
    pageNumber: route.page,
    searchTerm: route.q,
    matches: matchesAudit,
    onAccessChange,
  });

  const peekId = route.peek?.kind === "audit" ? route.peek.id : null;

  function openRow(audit: InternalAudit) {
    if (narrow) {
      onNavigate({ auditId: audit.id, revision: null, engagementId: null, peek: null, tab: null });
    } else {
      onNavigate({ peek: { kind: "audit", id: audit.id } });
    }
  }

  const columns: TableColumn<InternalAudit>[] = narrow
    ? [{
        key: "audit",
        header: "Internal audit",
        width: proportional(1),
        renderCell: (audit) => (
          <VStack gap={1}>
            <Link
              href={internalAuditHref(audit.id)}
              onClick={(event) => {
                event.preventDefault();
                openRow(audit);
              }}
            >
              {audit.title}
            </Link>
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>IA-{audit.id}</Fact>
              <Fact>{audit.auditor ? personName(audit.auditor) : audit.auditorName}</Fact>
              <Fact>{audit.findingCount} {audit.findingCount === 1 ? "finding" : "findings"}</Fact>
            </Text>
            <HStack gap={3} vAlign="center" wrap="wrap">
              <AuditStatusText status={audit.status} />
              {audit.auditDate ? (
                <Text type="supporting" color="secondary">
                  Held <DateText value={audit.auditDate} />
                </Text>
              ) : (
                <DueText
                  date={audit.plannedDate}
                  state={audit.status !== "completed" && audit.overdue ? "overdue" : "none"}
                  prefix={audit.status === "planned" ? undefined : "Planned"}
                />
              )}
            </HStack>
          </VStack>
        ),
      }]
    : [
        {
          key: "title",
          header: "Audit",
          width: proportional(2.4, { minWidth: 0 }),
          renderCell: (audit) => (
            <VStack gap={0.5}>
              <Link
                href={governanceHref({ section: "audits", peek: { kind: "audit", id: audit.id } })}
                aria-current={peekId === audit.id ? "true" : undefined}
                onClick={(event) => {
                  event.preventDefault();
                  openRow(audit);
                }}
              >
                {audit.title}
              </Link>
              <Text type="supporting" color="secondary" className="oc-facts-line">
                <Fact>IA-{audit.id}</Fact>
                <Fact>{audit.findingCount} {audit.findingCount === 1 ? "finding" : "findings"}</Fact>
                {audit.independenceConflictControlIds.length > 0 && <Fact>Independence acknowledged</Fact>}
              </Text>
            </VStack>
          ),
        },
        {
          key: "auditor",
          header: "Auditor",
          width: proportional(1.3, { minWidth: 0 }),
          renderCell: (audit) => (
            audit.auditor
              ? <Person person={audit.auditor} />
              : <Text>{audit.auditorName}</Text>
          ),
        },
        {
          key: "status",
          header: "Status",
          width: proportional(1.1, { minWidth: 0 }),
          renderCell: (audit) => <AuditStatusText status={audit.status} />,
        },
        {
          key: "date",
          header: "Planned / held",
          width: proportional(1.2, { minWidth: 0 }),
          renderCell: (audit) => (
            audit.auditDate
              ? <DateText value={audit.auditDate} />
              : (
                <DueText
                  date={audit.plannedDate}
                  state={audit.status !== "completed" && audit.overdue ? "overdue" : "none"}
                />
              )
          ),
        },
      ];

  const hasFilters = Boolean(route.status || route.q.trim());
  const statusSummary = !list.loaded
    ? "Loading internal audits"
    : list.isDraining
      ? (list.isSearching ? "Searching internal audits" : "Loading internal audit page")
      : list.totalCount > list.items.length && list.rangeStart > 0
        ? `Showing ${list.rangeStart}–${list.rangeEnd} of ${list.totalCount} audits · newest first`
        : `Showing ${list.totalCount} ${list.totalCount === 1 ? "audit" : "audits"} · newest first`;

  return (
    <VStack gap={4}>
      <HStack gap={3} vAlign="center" wrap="wrap">
        <TextInput
          label="Search internal audits"
          isLabelHidden
          placeholder="Search audits"
          type="search"
          value={route.q}
          onChange={(q) => onNavigate({ q, page: 1, before: null }, true)}
          width={narrow ? "100%" : undefined}
        />
        <MultiSelector
          label="Status"
          isLabelHidden
          placeholder="Any status"
          hasClear
          options={STATUS_OPTIONS}
          value={route.status ? [route.status] : []}
          onChange={(values) => onNavigate({ status: values[values.length - 1] ?? "", page: 1, before: null }, true)}
          width={narrow ? "100%" : undefined}
        />
        <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
          {statusSummary}
        </Text>
      </HStack>

      {list.status === "unavailable" ? (
        <Banner
          status="warning"
          role="alert"
          title="Internal audits are not available in this workspace"
        />
      ) : (
        <>
          {list.status === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Internal audits could not be loaded"
              description={list.loaded ? "Showing the last loaded list." : undefined}
              endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
            />
          )}

          {(!list.loaded && list.busy) || (list.isDraining && list.items.length === 0) ? (
            <VStack gap={2} role="status" aria-busy="true" aria-label="Loading internal audits">
              {[0, 1, 2].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
            </VStack>
          ) : list.items.length > 0 ? (
            <VStack gap={3}>
              <Table
                aria-label="Internal audits"
                aria-busy={list.busy}
                data={list.items}
                idKey="id"
                columns={columns}
                density="compact"
                dividers="rows"
                hasHover
                verticalAlign="middle"
              />
              {(route.page > 1 || list.hasMore) && (
                <Pagination
                  label="Internal audit pages"
                  page={route.page}
                  totalPages={list.totalPages}
                  isDisabled={list.busy}
                  onChange={(target) => onNavigate({ page: target })}
                />
              )}
            </VStack>
          ) : list.loaded && route.page > 1 && list.totalCount > 0 ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title="No internal audits on this page"
              description="The register changed since this page was read."
              actions={<Button label="Go to first page" variant="secondary" onClick={() => onNavigate({ page: 1 })} />}
            />
          ) : list.loaded && hasFilters ? (
            <EmptyState
              headingLevel={2}
              title="No internal audits match"
              description="Change or clear the filters to see more audits."
              actions={
                <Button
                  label="Clear filters"
                  variant="secondary"
                  onClick={() => onNavigate({ status: "", q: "", page: 1, before: null }, true)}
                />
              }
            />
          ) : list.loaded ? (
            <EmptyState
              headingLevel={2}
              title="No internal audits recorded"
              description={operator
                ? "Plan your first internal audit to record scope, criteria, auditor independence, and findings."
                : "Internal audits selected in your audit engagements appear here."}
              actions={operator ? <Button label="Plan internal audit" variant="secondary" onClick={onPlanAudit} /> : undefined}
            />
          ) : null}
        </>
      )}

      {peekId && (
        <AuditPeek
          access={access}
          auditId={peekId}
          operator={operator}
          onClose={() => onNavigate({ peek: null })}
          onOpenFull={(id) => onNavigate({ auditId: id, revision: null, engagementId: null, peek: null, tab: null })}
          onRevise={(id) => {
            onNavigate({ peek: null }, true);
            onReviseAudit(id);
          }}
          onAccessChange={onAccessChange}
        />
      )}
    </VStack>
  );
}
