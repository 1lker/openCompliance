import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  Facts,
  FilterBar,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PeekSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import type { GovernanceRegisterShellProps } from "./InternalAuditsView";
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
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  onOpenFull,
  onRevise,
}: {
  access: WorkspaceAccess;
  auditId: string;
  operator: boolean;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
  onClose: () => void;
  onOpenFull: (id: string) => void;
  onRevise: (id: string) => void;
}) {
  const detailQuery = useQuery(internalAuditDetailQuery(access, auditId));

  const detail = detailQuery.data;
  const audit = detail?.audit;
  const fullHref = internalAuditHref(auditId);

  return (
    <PeekPanel
      title={audit?.title ?? "Internal audit"}
      subtitle={audit ? `IA-${audit.id} · Revision ${audit.revision}` : undefined}
      isOpen
      focusKey={auditId}
      hasNavigation={hasNavigation}
      onPrevious={onPrevious}
      onNext={onNext}
      onClose={onClose}
      footer={audit ? (
        <>
          <Button
            label="Open full record"
            variant="secondary"
            href={fullHref}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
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
        <PeekSkeleton label="Loading internal audit" />
      ) : detailQuery.isError && !detail ? (
        <PageFailure
          kind="load"
          title="Could not load internal audit"
          description="It may not exist or may not be shared with you."
          onRetry={() => void detailQuery.refetch()}
        />
      ) : detail && audit ? (
        <>
          <ContentStack>
            <AuditStatusText status={audit.status} />
            {audit.independenceConflictControlIds.length > 0 && (
              <Banner
                status="warning"
                title="Independence warning acknowledged"
                description={audit.independenceConflictReason ?? undefined}
              />
            )}
            <Facts placement="peek">
              <MetadataListItem label="Auditor">
                {audit.auditor ? <Person person={audit.auditor} inline /> : <Text>{audit.auditorName}</Text>}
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
              {(audit.status !== "planned" || Boolean(audit.auditDate)) && (
                <MetadataListItem label="Audit date">
                  {audit.auditDate ? <DateText value={audit.auditDate} /> : <Text color="secondary">Not recorded</Text>}
                </MetadataListItem>
              )}
              {(audit.status !== "planned" || detail.findings.length > 0) && (
                <MetadataListItem label="Findings">
                  <Text hasTabularNumbers>{detail.findings.length}</Text>
                </MetadataListItem>
              )}
              <MetadataListItem label="Audited controls">
                <Text hasTabularNumbers>{detail.auditedControls.length}</Text>
              </MetadataListItem>
            </Facts>
          </ContentStack>
          <PeekBlock title="Scope">
            <WrittenText as="p">{audit.scope}</WrittenText>
          </PeekBlock>
          <PeekBlock title="Criteria">
            <WrittenText as="p">{audit.criteria}</WrittenText>
          </PeekBlock>
          <PeekBlock>
            <TightStack>
              <Link
                href={internalAuditHref(audit.id, "overview")}
                onClick={(event) => {
                  if (!isPlainLinkClick(event)) return;
                  event.preventDefault();
                  onOpenFull(audit.id);
                }}
              >
                Overview · {detail.auditedControls.length} {detail.auditedControls.length === 1 ? "control" : "controls"}
              </Link>
              <Link href={internalAuditHref(audit.id, "findings")}>
                Findings · {detail.findings.length}
              </Link>
              <Link href={internalAuditHref(audit.id, "history")}>
                History · {detail.revisionCount} {detail.revisionCount === 1 ? "revision" : "revisions"}
              </Link>
            </TightStack>
          </PeekBlock>
        </>
      ) : null}
    </PeekPanel>
  );
}

/** Internal audits register table + peek (DESIGN.md pattern 1). */
export default function InternalAuditsSection({
  access,
  route,
  operator,
  shell,
  hasOpenDrawer,
  recentlySavedRowId,
  onRecentlySavedEnd,
  onNavigate,
  onPlanAudit,
  onReviseAudit,
}: {
  access: WorkspaceAccess;
  route: GovernanceRoute;
  operator: boolean;
  shell: GovernanceRegisterShellProps;
  hasOpenDrawer: boolean;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onNavigate: (next: Partial<GovernanceRoute>, options?: boolean | NavigateSearchOptions) => void;
  onPlanAudit: () => void;
  onReviseAudit: (id: string) => void;
}) {
  const narrow = useIsNarrow();
  const serverStatus = route.status.length === 1 ? (route.status[0] ?? "") : "";
  const statusFilterSet = useMemo(() => new Set(route.status), [route.status]);
  const filterByStatus = useCallback(
    (audit: InternalAudit) => statusFilterSet.has(audit.status),
    [statusFilterSet],
  );
  const queryKey = useMemo(
    () => governanceKeys.auditList(access, serverStatus ? [serverStatus] : []),
    [access, serverStatus],
  );
  const readPage = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listInternalAudits(access, { status: serverStatus, before }, signal).then((page) => ({
        items: page.audits,
        nextBefore: page.nextBefore,
        total: page.total,
      })),
    [access, serverStatus],
  );
  const list = useGovernancePagedList({
    queryKey,
    readPage,
    pageNumber: route.page,
    searchTerm: route.q,
    matches: matchesAudit,
    isClientFiltered: route.status.length > 1,
    filterItem: filterByStatus,
  });

  const peekId = route.peek?.kind === "audit" ? route.peek.id : null;
  const peekIndex = peekId ? list.items.findIndex((audit) => audit.id === peekId) : -1;
  const previousAudit = peekIndex > 0 ? list.items[peekIndex - 1] ?? null : null;
  const nextAudit = peekIndex >= 0 && peekIndex + 1 < list.items.length ? list.items[peekIndex + 1] ?? null : null;
  const activePeek = useMemo(
    () => (peekId && !hasOpenDrawer
      ? {
        id: peekId,
        hasNavigation: previousAudit !== null || nextAudit !== null,
        previousId: previousAudit?.id ?? null,
        nextId: nextAudit?.id ?? null,
      }
      : null),
    [hasOpenDrawer, nextAudit?.id, peekId, previousAudit?.id],
  );

  function openRow(audit: InternalAudit) {
    if (narrow) {
      onNavigate({ auditId: audit.id, revision: null, engagementId: null, peek: null, tab: null });
    } else {
      onNavigate({ peek: { kind: "audit", id: audit.id } }, { replace: peekId !== null, settled: true });
    }
  }

  const columns: TableColumn<InternalAudit>[] = [
    {
      key: "title",
      header: "Audit",
      width: proportional(2.4, { minWidth: 0 }),
      renderCell: (audit) => (
        <ItemLines
          lead={(
            <Link
              href={governanceHref({
                ...route,
                section: "audits",
                auditId: null,
                reviewId: null,
                nonconformityId: null,
                peek: { kind: "audit", id: audit.id },
              })}
              aria-current={peekId === audit.id ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                openRow(audit);
              }}
            >
              {audit.title}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>IA-{audit.id}</InlineFact>
              {(audit.status !== "planned" || audit.findingCount > 0) && (
                <InlineFact>{audit.findingCount} {audit.findingCount === 1 ? "finding" : "findings"}</InlineFact>
              )}
              {audit.independenceConflictControlIds.length > 0 && <InlineFact>Independence acknowledged</InlineFact>}
            </InlineFacts>
          )}
        />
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

  const narrowColumns: TableColumn<InternalAudit>[] = [
    {
      key: "audit",
      header: "Internal audit",
      width: proportional(1),
      renderCell: (audit) => (
        <ItemLines
          lead={(
            <Link
              href={internalAuditHref(audit.id)}
              aria-current={peekId === audit.id ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                openRow(audit);
              }}
            >
              {audit.title}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>IA-{audit.id}</InlineFact>
              <InlineFact>{audit.auditor ? personName(audit.auditor) : audit.auditorName}</InlineFact>
              {(audit.status !== "planned" || audit.findingCount > 0) && (
                <InlineFact>{audit.findingCount} {audit.findingCount === 1 ? "finding" : "findings"}</InlineFact>
              )}
            </InlineFacts>
          )}
          body={(
            <InlineRow>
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
            </InlineRow>
          )}
        />
      ),
    },
  ];

  const hasFilters = route.status.length > 0 || Boolean(route.q.trim());
  const statusSummary = !list.loaded
    ? "Loading internal audits"
    : list.isDraining
      ? (list.isSearching ? "Searching internal audits" : "Loading internal audit page")
      : list.totalCount > list.items.length && list.rangeStart > 0
        ? `Showing ${list.rangeStart}–${list.rangeEnd} of ${list.totalCount} audits · newest first`
        : `Showing ${list.totalCount} ${list.totalCount === 1 ? "audit" : "audits"} · newest first`;

  const filterBar = (
    <FilterBar count={statusSummary}>
      <TextInput
        label="Search internal audits"
        isLabelHidden
        placeholder="Search audits"
        type="search"
        value={route.q}
        onChange={(q) => onNavigate({ q, page: 1, before: null }, true)}
      />
      <MultiSelector
        label="Status"
        isLabelHidden
        placeholder="Any status"
        hasClear
        options={STATUS_OPTIONS}
        value={route.status}
        onChange={(values) => onNavigate({ status: values, page: 1, before: null }, true)}
      />
    </FilterBar>
  );

  return (
    <Page
      type="register"
      title={shell.title}
      description={shell.description}
      primaryAction={shell.primaryAction}
      secondaryActions={shell.secondaryActions}
      toolbar={filterBar}
      facts={shell.facts}
      overlays={shell.overlays}
    >
      <ContentStack>

      {list.status === "unavailable" ? (
        <PageFailure
          kind="denied"
          title="Internal audits are not available in this workspace"
        />
      ) : (
        <>
          {list.status === "error" && (
            <PageFailure
              kind={list.loaded ? "refresh" : "load"}
              announcement="alert"
              title="Internal audits could not be loaded"
              description={list.loaded ? "Showing the last loaded list." : undefined}
              onRetry={list.retry}
            />
          )}

          {(!list.loaded && list.busy) || (list.isDraining && list.items.length === 0) ? (
            <RegionSkeleton label="Loading internal audits" rows={3} />
          ) : list.items.length > 0 ? (
            <RegisterTable
              kind="records"
              aria-label="Internal audits"
              aria-busy={list.busy}
              data={list.items}
              idKey="id"
              columns={columns}
              narrowColumns={narrowColumns}
              verticalAlign="middle"
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={onRecentlySavedEnd}
              pagination={(route.page > 1 || list.hasMore) ? (
                <Pagination
                  label="Internal audit pages"
                  page={route.page}
                  totalPages={list.totalPages}
                  isDisabled={list.busy}
                  onChange={(target) => onNavigate({ page: target })}
                />
              ) : undefined}
            />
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
                  onClick={() => onNavigate({ status: [], q: "", page: 1, before: null }, true)}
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

      <OverlayPresence value={activePeek}>
        {(active) => {
          const { previousId, nextId } = active;
          return (
            <AuditPeek
              access={access}
              auditId={active.id}
              operator={operator}
              hasNavigation={active.hasNavigation}
              onPrevious={previousId
                ? () => onNavigate({ peek: { kind: "audit", id: previousId } }, { replace: true, settled: true })
                : undefined}
              onNext={nextId
                ? () => onNavigate({ peek: { kind: "audit", id: nextId } }, { replace: true, settled: true })
                : undefined}
              onClose={() => onNavigate({ peek: null }, { unwindPeek: true, settled: true })}
              onOpenFull={(id) => onNavigate({ auditId: id, revision: null, engagementId: null, peek: null, tab: null })}
              onRevise={(id) => {
                onNavigate({ peek: null }, { unwindPeek: true, settled: true });
                onReviseAudit(id);
              }}
            />
          );
        }}
      </OverlayPresence>
      </ContentStack>
    </Page>
  );
}
