import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { isNotFoundError } from "../shared/apiError";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  Facts,
  FilterBar,
  InlineFacts,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { auditsListTabs } from "../audits/AuditsShell";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person, personFact } from "../ui/Person";
import { personName } from "../ui/personName";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PeekSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import type { GovernanceRegisterShellProps } from "./InternalAuditsView";
import { AUDIT_STATUS_LABELS } from "./constants";
import { governanceKeys, internalAuditDetailQuery, useGovernancePagedList } from "./queries";
import { governanceHref, type GovernanceRoute } from "./route";
import { auditDateFact } from "./rowFacts";
import { AuditStatusText } from "./StatusBadges";
import { listInternalAudits } from "./transport";
import type { InternalAudit, InternalAuditStatus } from "./types";
import { Pager, EmptyState as OcEmptyState, PeekNotFound } from "../ui/states";

const STATUS_OPTIONS = (Object.keys(AUDIT_STATUS_LABELS) as InternalAuditStatus[]).map((value) => ({
  value,
  get label() { return AUDIT_STATUS_LABELS[value]; },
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
  fullHref,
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
  fullHref: string;
  onOpenFull: (id: string) => void;
  onRevise: (id: string) => void;
}) {
  const { t } = useTranslation("audit-review");
  const detailQuery = useQuery(internalAuditDetailQuery(access, auditId));

  const detail = detailQuery.data;
  const audit = detail?.audit;

  return (
    <PeekPanel
      title={audit?.title ?? t("internalAudit")}
      subtitle={audit ? t("auditRevision", { id: audit.id, revision: formatCount(audit.revision) }) : undefined}
      status={detail && audit ? <AuditStatusText status={audit.status} /> : undefined}
      isOpen
      focusKey={auditId}
      hasNavigation={hasNavigation}
      onPrevious={onPrevious}
      onNext={onNext}
      onClose={onClose}
      footer={audit ? (
        <>
          <Button
            label={t("openFullRecord")}
            variant="secondary"
            href={fullHref}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              onOpenFull(audit.id);
            }}
          />
          {operator && audit.status !== "completed" && (
            <Button label={t("reviseAudit")} variant="primary" onClick={() => onRevise(audit.id)} />
          )}
        </>
      ) : undefined}
    >
      {detailQuery.isLoading && !detail ? (
        <PeekSkeleton label={t("loadingInternalAudit")} />
      ) : isNotFoundError(detailQuery.error) && !detail ? (
        <PeekNotFound title={t("internalAuditNotFound")} />
      ) : detailQuery.isError && !detail ? (
        <PageFailure
          kind="load"
          title={t("couldNotLoadInternalAudit")}
          onRetry={() => void detailQuery.refetch()}
        />
      ) : detail && audit ? (
        <>
          <ContentStack>
            {audit.independenceConflictControlIds.length > 0 && (
              <Banner
                status="warning"
                title={t("independenceWarningAcknowledged")}
                description={audit.independenceConflictReason ?? undefined}
              />
            )}
            <Facts placement="peek">
              <MetadataListItem label={t("auditor")}>
                {audit.auditor ? <Person person={audit.auditor} inline /> : <Text>{audit.auditorName}</Text>}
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
              {(audit.status !== "planned" || Boolean(audit.auditDate)) && (
                <MetadataListItem label={t("auditDate")}>
                  {audit.auditDate ? <DateText value={audit.auditDate} /> : <Text color="secondary">{t("notRecorded")}</Text>}
                </MetadataListItem>
              )}
              {(audit.status !== "planned" || detail.findings.length > 0) && (
                <MetadataListItem label={t("findings")}>
                  <Text hasTabularNumbers>{formatCount(detail.findings.length)}</Text>
                </MetadataListItem>
              )}
              <MetadataListItem label={t("auditedControls")}>
                <Text hasTabularNumbers>{formatCount(detail.auditedControls.length)}</Text>
              </MetadataListItem>
            </Facts>
          </ContentStack>
          <PeekBlock title={t("scope")}>
            <WrittenText as="p">{audit.scope}</WrittenText>
          </PeekBlock>
          <PeekBlock title={t("criteria")}>
            <WrittenText as="p">{audit.criteria}</WrittenText>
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
  const { t } = useTranslation("audit-review");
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

  // Wide: the title opens the peek in place; narrow: it opens the record, as before.
  const titleLink = (audit: InternalAudit) => (
    <Link
      href={narrow ? governanceHref({ ...route, auditId: audit.id }) : governanceHref({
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
  );

  // One column of two-line rows at every width (list-row spec): the title with its status at the end of the title
  // line, over reference, auditor and findings, with the audit's one date at the end of that line, under the status.
  const hasFindingCount = (audit: InternalAudit) => audit.status !== "planned" || audit.findingCount > 0;
  const showFindings = list.items.some(hasFindingCount);
  const columns: TableColumn<InternalAudit>[] = [{
    key: "audit",
    header: t("internalAudit"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (audit) => (
      <RowSummary
        title={titleLink(audit)}
        status={<AuditStatusText status={audit.status} />}
        meta={(
          <InlineFacts
            items={[
              t("auditId", { id: audit.id }),
              audit.auditor ? personFact(audit.auditor) : audit.auditorName,
              hasFindingCount(audit)
                ? t("findingCount", { count: audit.findingCount, total: formatCount(audit.findingCount) })
                : null,
            ]}
          />
        )}
        date={auditDateFact(audit)}
        columns={[
          { key: "id", size: "reference", content: t("auditId", { id: audit.id }) },
          { key: "auditor", size: "date", content: audit.auditor ? personFact(audit.auditor) : audit.auditorName },
          ...(showFindings ? [{
            key: "findings",
            size: "short" as const,
            content: hasFindingCount(audit) ? t("findingCount", { count: audit.findingCount, total: formatCount(audit.findingCount) }) : undefined,
          }] : []),
          { key: "date", size: "date", content: auditDateFact(audit) },
        ]}
      />
    ),
  }];

  const factHeaders = [
    { key: "id", label: t("referenceColumn") },
    { key: "auditor", label: t("auditor") },
    ...(showFindings ? [{ key: "findings", label: t("findings") }] : []),
    { key: "date", label: t("dateColumn") },
    { key: "status", label: t("status") },
  ];

  const hasFilters = route.status.length > 0 || Boolean(route.q.trim());
  // A list that could not be read says so in its banner; its count does not go on saying that it loads.
  const statusSummary = !list.loaded
    ? list.status === "error" ? undefined : t("loadingInternalAudits")
    : list.isDraining
      ? (list.isSearching ? t("searchingInternalAudits") : t("loadingInternalAuditPage"))
      : list.totalCount > list.items.length && list.rangeStart > 0
        ? t("auditRange", { start: formatCount(list.rangeStart), end: formatCount(list.rangeEnd), total: formatCount(list.totalCount) })
        : t("auditCount", { count: list.totalCount, total: formatCount(list.totalCount) });

  const filterBar = (
    <FilterBar count={narrow ? <VisuallyHidden role="status">{statusSummary}</VisuallyHidden> : statusSummary}>
      <TextInput
        label={t("searchInternalAudits")}
        isLabelHidden
        placeholder={t("searchAudits")}
        type="search"
        startIcon="search"
        value={route.q}
        onChange={(q) => onNavigate({ q, page: 1, before: null }, true)}
      />
      <MultiSelector
        label={t("status")}
        isLabelHidden
        placeholder={t("status")}
        hasClear
        options={STATUS_OPTIONS}
        value={route.status}
        onChange={(values) => onNavigate({ status: values, page: 1, before: null }, true)}
      />
    </FilterBar>
  );

  return (
    <PageHostProvider areaTabs={auditsListTabs(access, "internal-audits", filterBar)}>
      <Page
        type="register"
        title={shell.title}
        primaryAction={shell.primaryAction}
        secondaryActions={shell.secondaryActions}
        facts={shell.facts}
        overlays={shell.overlays}
      >
        <ContentStack>

        {list.status === "unavailable" ? (
          <PageFailure
            kind="denied"
            title={t("internalAuditsAreNotAvailableInThisWorkspace")}
          />
        ) : (
          <>
            {list.status === "error" && (
              <PageFailure
                kind={list.loaded ? "refresh" : "load"}
                announcement="alert"
                title={t("internalAuditsCouldNotBeLoaded")}
                description={list.loaded ? t("showingTheLastLoadedList") : undefined}
                onRetry={list.retry}
              />
            )}

            {(!list.loaded && list.busy) || (list.isDraining && list.items.length === 0) ? (
              <RegionSkeleton label={t("loadingInternalAudits")} rows={3} />
            ) : list.items.length > 0 ? (
              <RegisterTable
                kind="records"
                aria-label={t("internalAudits")}
                aria-busy={list.busy}
                data={list.items}
                idKey="id"
                columns={columns}
                factHeaders={factHeaders}
                isOneColumnList
                recentlySavedRowId={recentlySavedRowId}
                onRecentlySavedEnd={onRecentlySavedEnd}
                pagination={(route.page > 1 || list.hasMore) ? (
                  <Pager
                    label={t("internalAuditPages")}
                    page={route.page}
                    pageSize={list.pageSize}
                    itemCount={list.items.length}
                    totalPages={list.totalPages}
                    hasMore={list.hasMore}
                    isDisabled={list.busy}
                    onChange={(target) => onNavigate({ page: target })}
                  />
                ) : undefined}
              />
            ) : list.loaded && route.page > 1 && list.totalCount > 0 ? (
              <EmptyState
                isCompact
                headingLevel={2}
                title={t("noInternalAuditsOnThisPage")}
                description={t("theRegisterChangedSinceThisPageWasRead")}
                actions={<Button label={t("goToFirstPage")} variant="secondary" onClick={() => onNavigate({ page: 1 })} />}
              />
            ) : list.loaded && hasFilters ? (
              <OcEmptyState variant="no-results"
                headingLevel={2}
                hint={t("filterAuditsHint")}
                action={
                  <Button
                    label={t("clearFilters")}
                    variant="secondary"
                    onClick={() => onNavigate({ status: [], q: "", page: 1, before: null }, true)}
                  />
                }>
                {t("noInternalAuditsMatch")}
              </OcEmptyState>
            ) : list.loaded ? (
              <OcEmptyState variant="first-use" headingLevel={2}
                hint={operator
                  ? t("planYourFirstInternalAuditToRecordScope")
                  : t("internalAuditsSelectedInYourAuditEngagementsAppear")}
                action={operator ? <Button data-create-action="true" label={t("planInternalAudit")} variant="secondary" onClick={onPlanAudit} /> : undefined}>
                {operator ? t("noInternalAuditsRecorded") : t("noInternalAuditsShared")}
              </OcEmptyState>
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
                fullHref={governanceHref({ ...route, auditId: active.id })}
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
    </PageHostProvider>
  );
}
