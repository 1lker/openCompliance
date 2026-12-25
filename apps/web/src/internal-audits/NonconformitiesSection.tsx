import { overflowLabels, formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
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
import { useCallback, useMemo, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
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
import { OwnerField } from "../ui/people/OwnerField";
import { PersonFact } from "../ui/Person";
import { personName } from "../ui/personName";
import { personInSentence } from "../program-scope/ScopeRecords";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PeekSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import type { GovernanceRegisterShellProps } from "./InternalAuditsView";
import {
  isReadyForEffectivenessReview,
  NONCONFORMITY_SOURCE_LABELS,
  NONCONFORMITY_STATUS_LABELS,
} from "./constants";
import { useNonconformityOwnerSave } from "./ownerSave";
import { governanceKeys, nonconformityDetailQuery, useGovernancePagedList } from "./queries";
import { governanceHref, type GovernanceRoute } from "./route";
import { PersonCell } from "../ui/layout/RowFacts";
import { correctiveDueFact, SeverityFact } from "./rowFacts";
import { NonconformityStatusText } from "./StatusBadges";
import { listNonconformities } from "./transport";
import type { Nonconformity, NonconformitySourceKind, NonconformityStatus } from "./types";
import { Pager, EmptyState as OcEmptyState, PeekNotFound } from "../ui/states";
import { TASK_OWNER } from "../shared/ownerEligibility";

const STATUS_OPTIONS = (Object.keys(NONCONFORMITY_STATUS_LABELS) as NonconformityStatus[]).map((value) => ({
  value,
  get label() { return NONCONFORMITY_STATUS_LABELS[value]; },
}));

const SOURCE_OPTIONS = (Object.keys(NONCONFORMITY_SOURCE_LABELS) as NonconformitySourceKind[]).map((value) => ({
  value,
  get label() { return NONCONFORMITY_SOURCE_LABELS[value]; },
}));

function ownerLabel(nc: Nonconformity): string {
  return nc.owner ? personName(nc.owner) : nc.ownerMemberId ? translate("unknownMember") : translate("noOwner");
}

/** The owner as one fact on a meta line: the name, and "left the workspace" when an operator's view says so. */
function ownerFact(nc: Nonconformity): ReactNode {
  return nc.ownerMemberId && !nc.owner ? translate("unknownMember") : <PersonFact key="owner" person={nc.owner} emptyLabel={translate("noOwner")} />;
}

function matchesNonconformity(nc: Nonconformity, term: string): boolean {
  return nc.title.toLowerCase().includes(term)
    || nc.description.toLowerCase().includes(term)
    || ownerLabel(nc).toLowerCase().includes(term);
}

function NonconformityPeek({
  access,
  nonconformityId,
  canManageProgram,
  canUpdateNonconformity,
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  fullHref,
  onOpenFull,
  onEdit,
  onReviewEffectiveness,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  nonconformityId: string;
  canManageProgram: boolean;
  canUpdateNonconformity: boolean;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
  onClose: () => void;
  fullHref: string;
  onOpenFull: (id: string) => void;
  onEdit: (id: string) => void;
  onReviewEffectiveness: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const detailQuery = useQuery(nonconformityDetailQuery(access, nonconformityId));
  const ownerSave = useNonconformityOwnerSave(access);

  const detail = detailQuery.data;
  const nc = detail?.nonconformity;
  const open = nc ? nc.status !== "closed" : false;
  const canEdit = Boolean(
    nc && open && (canManageProgram || (canUpdateNonconformity && nc.ownerMemberId === access.memberId)),
  );
  const promoteEffectiveness = Boolean(
    nc && open && canManageProgram && isReadyForEffectivenessReview(access.memberId, nc),
  );

  return (
    <PeekPanel
      title={nc?.title ?? t("correctiveAction")}
      subtitle={nc ? t("ncRevision", { id: nc.id, revision: formatCount(nc.revision) }) : undefined}
      status={detail && nc ? <NonconformityStatusText status={nc.status} /> : undefined}
      isOpen
      focusKey={nonconformityId}
      hasNavigation={hasNavigation}
      onPrevious={onPrevious}
      onNext={onNext}
      onClose={onClose}
      footer={nc ? (
        <>
          <Button
            label={t("openFullRecord")}
            variant="secondary"
            href={fullHref}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              onOpenFull(nc.id);
            }}
          />
          {promoteEffectiveness ? (
            <Button
              label={t("recordEffectivenessReview")}
              variant="primary"
              onClick={() => onReviewEffectiveness(nc.id)}
            />
          ) : canEdit ? (
            <Button
              label={t("editDetails")}
              variant="primary"
              onClick={() => onEdit(nc.id)}
            />
          ) : null}
        </>
      ) : undefined}
    >
      {detailQuery.isLoading && !detail ? (
        <PeekSkeleton label={t("loadingCorrectiveAction")} />
      ) : isNotFoundError(detailQuery.error) && !detail ? (
        <PeekNotFound title={t("correctiveActionNotFound")} />
      ) : detailQuery.isError && !detail ? (
        <PageFailure
          kind="load"
          title={t("couldNotLoadCorrectiveAction")}
          onRetry={() => void detailQuery.refetch()}
        />
      ) : detail && nc ? (
        <>
          <ContentStack>
            <Facts placement="peek">
              <MetadataListItem label={t("source")}>
                <Text>{NONCONFORMITY_SOURCE_LABELS[nc.sourceKind]}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("severity")}>
                <SeverityFact severity={nc.severity} isLabelled />
              </MetadataListItem>
              <MetadataListItem label={t("owner")}>
                <OwnerField
                  access={access}
                  owner={nc.owner}
                  eligible={TASK_OWNER}
                  canChange={canManageProgram && open}
                  onSave={(memberId, requestId) => ownerSave.save(nc, memberId, requestId)}
                  onReload={() => ownerSave.reload(nc.id)}
                  onAuthFailure={onAccessChange}
                />
              </MetadataListItem>
              <MetadataListItem label={t("dueDate")}>
                {nc.status === "closed"
                  ? <DateText value={nc.dueOn} />
                  : <DueText date={nc.dueOn} state={nc.overdue ? "overdue" : "none"} />}
              </MetadataListItem>
              <MetadataListItem label={t("effectivenessReviews")}>
                <Text hasTabularNumbers>{formatCount(detail.effectivenessReviews.length)}</Text>
              </MetadataListItem>
            </Facts>
          </ContentStack>
          <PeekBlock title={t("description")}>
            <WrittenText as="p">{nc.description}</WrittenText>
          </PeekBlock>
          {nc.correctiveAction && (
            <PeekBlock title={t("correctiveAction")}>
              <WrittenText as="p">{nc.correctiveAction}</WrittenText>
            </PeekBlock>
          )}
        </>
      ) : null}
    </PeekPanel>
  );
}

/** Nonconformities and corrective actions register table + peek (DESIGN.md pattern 1). */
export default function NonconformitiesSection({
  access,
  route,
  canManageProgram,
  canReadProgramRecords,
  canUpdateNonconformity,
  shell,
  hasOpenDrawer,
  recentlySavedRowId,
  onRecentlySavedEnd,
  onNavigate,
  onRecordNonconformity,
  onEditNonconformity,
  onReviewEffectiveness,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: GovernanceRoute;
  canManageProgram: boolean;
  canReadProgramRecords: boolean;
  canUpdateNonconformity: boolean;
  shell: GovernanceRegisterShellProps;
  hasOpenDrawer: boolean;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onNavigate: (next: Partial<GovernanceRoute>, options?: boolean | NavigateSearchOptions) => void;
  onRecordNonconformity: () => void;
  onEditNonconformity: (id: string) => void;
  onReviewEffectiveness: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const narrow = useIsNarrow();
  const serverStatus = route.status.length === 1 ? (route.status[0] ?? "") : "";
  const serverSource = route.source.length === 1 ? (route.source[0] ?? "") : "";
  const statusFilterSet = useMemo(() => new Set(route.status), [route.status]);
  const sourceFilterSet = useMemo(() => new Set(route.source), [route.source]);
  const filterByFacets = useCallback(
    (nc: Nonconformity) =>
      (route.status.length <= 1 || statusFilterSet.has(nc.status))
      && (route.source.length <= 1 || sourceFilterSet.has(nc.sourceKind)),
    [route.source.length, route.status.length, sourceFilterSet, statusFilterSet],
  );
  const queryKey = useMemo(
    () => governanceKeys.nonconformityList(
      access,
      serverStatus ? [serverStatus] : [],
      serverSource ? [serverSource] : [],
    ),
    [access, serverSource, serverStatus],
  );
  const readPage = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listNonconformities(access, { status: serverStatus, sourceKind: serverSource, before }, signal).then((page) => ({
        items: page.nonconformities,
        nextBefore: page.nextBefore,
        total: page.total,
      })),
    [access, serverSource, serverStatus],
  );
  const list = useGovernancePagedList({
    queryKey,
    readPage,
    pageNumber: route.page,
    searchTerm: route.q,
    matches: matchesNonconformity,
    isClientFiltered: route.status.length > 1 || route.source.length > 1,
    filterItem: filterByFacets,
  });

  const peekId = route.peek?.kind === "nonconformity" ? route.peek.id : null;
  const peekIndex = peekId ? list.items.findIndex((nc) => nc.id === peekId) : -1;
  const previousNc = peekIndex > 0 ? list.items[peekIndex - 1] ?? null : null;
  const nextNc = peekIndex >= 0 && peekIndex + 1 < list.items.length ? list.items[peekIndex + 1] ?? null : null;
  const activePeek = useMemo(
    () => (peekId && !hasOpenDrawer
      ? {
        id: peekId,
        hasNavigation: previousNc !== null || nextNc !== null,
        previousId: previousNc?.id ?? null,
        nextId: nextNc?.id ?? null,
      }
      : null),
    [hasOpenDrawer, nextNc?.id, peekId, previousNc?.id],
  );

  function openRow(nc: Nonconformity) {
    if (narrow) {
      onNavigate({ nonconformityId: nc.id, revision: null, engagementId: null, peek: null, tab: null });
    } else {
      onNavigate({ peek: { kind: "nonconformity", id: nc.id } }, { replace: peekId !== null, settled: true });
    }
  }

  // Wide: the title opens the peek in place; narrow: it opens the record, as before.
  const titleLink = (nc: Nonconformity) => (
    <Link
      href={narrow ? governanceHref({ ...route, nonconformityId: nc.id }) : governanceHref({
        ...route,
        section: route.section,
        auditId: null,
        reviewId: null,
        nonconformityId: null,
        peek: { kind: "nonconformity", id: nc.id },
      })}
      aria-current={peekId === nc.id ? "true" : undefined}
      onClick={(event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        openRow(nc);
      }}
    >
      {nc.title}
    </Link>
  );

  // One column of two-line rows at every width (list-row spec): the title with its status at the end of the title
  // line, over reference, severity and owner, with the due date at the end of that line, under the status.
  const columns: TableColumn<Nonconformity>[] = [{
    key: "nonconformity",
    header: t("correctiveAction"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (nc) => (
      <RowSummary
        title={titleLink(nc)}
        status={<NonconformityStatusText status={nc.status} />}
        meta={(
          <InlineFacts
            items={[
              t("nc", { id: nc.id }),
              <SeverityFact key="severity" severity={nc.severity} />,
              ownerFact(nc),
            ]}
          />
        )}
        date={correctiveDueFact(nc)}
        columns={[
          { key: "id", size: "reference", content: t("nc", { id: nc.id }) },
          { key: "severity", size: "short", content: <SeverityFact severity={nc.severity} isLabelled /> },
          { key: "owner", size: "person", content: nc.owner ? <PersonCell person={nc.owner} label={personInSentence(nc.owner)} /> : ownerFact(nc) },
          { key: "due", size: "date", content: correctiveDueFact(nc) },
        ]}
      />
    ),
  }];

  const factHeaders = useMemo(() => [
    { key: "id", label: t("reference") }, { key: "severity", label: t("severity") },
    { key: "owner", label: t("owner") }, { key: "due", label: t("dueDate") }, { key: "status", label: t("status") },
  ], [t]);

  const hasFilters = route.status.length > 0 || route.source.length > 0 || Boolean(route.q.trim());
  // A list that could not be read says so in its banner; its count does not go on saying that it loads.
  const statusSummary = !list.loaded
    ? list.status === "error" ? undefined : t("loadingCorrectiveActions")
    : list.isDraining
      ? (list.isSearching ? t("searchingCorrectiveActions") : t("loadingCorrectiveActionPage"))
      : list.totalCount > list.items.length && list.rangeStart > 0
        ? t("ofCorrectiveActions", { rangeStart: formatCount(list.rangeStart), rangeEnd: formatCount(list.rangeEnd), totalCount: formatCount(list.totalCount) })
        : t("correctiveActionCount", { count: list.totalCount, totalCount: formatCount(list.totalCount) });

  const filterBar = (
    <FilterBar foldOnNarrow overflowLabels={overflowLabels} count={narrow ? <VisuallyHidden role="status">{statusSummary}</VisuallyHidden> : statusSummary}>
      <TextInput
        label={t("searchCorrectiveActions")}
        isLabelHidden
        placeholder={t("searchCorrectiveActions")}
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
      <MultiSelector
        label={t("source")}
        isLabelHidden
        placeholder={t("source")}
        hasClear
        options={SOURCE_OPTIONS}
        value={route.source}
        onChange={(values) => onNavigate({ source: values, page: 1, before: null }, true)}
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
            title={t("correctiveActionsAreNotAvailableInThis")}
          />
        ) : (
          <>
            {list.status === "error" && (
              <PageFailure
                kind={list.loaded ? "refresh" : "load"}
                announcement="alert"
                title={t("correctiveActionsCouldNotBeLoaded")}
                description={list.loaded ? t("showingTheLastLoadedList") : undefined}
                onRetry={list.retry}
              />
            )}

            {(!list.loaded && list.busy) || (list.isDraining && list.items.length === 0) ? (
              <RegionSkeleton label={t("loadingCorrectiveActions")} rows={3} />
            ) : list.items.length > 0 ? (
              <RegisterTable
                kind="records"
                aria-label={t("correctiveActions")}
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
                    label={t("correctiveActionPages")}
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
                title={t("noCorrectiveActionsOnThisPage")}
                description={t("theRegisterChangedSinceThisPageWas")}
                actions={<Button label={t("goToFirstPage")} variant="secondary" onClick={() => onNavigate({ page: 1 })} />}
              />
            ) : list.loaded && hasFilters ? (
              <OcEmptyState variant="no-results"
                headingLevel={2}
                hint={t("correctiveFiltersHint")}
                action={
                  <Button
                    label={t("clearFilters")}
                    variant="secondary"
                    onClick={() => onNavigate({ status: [], source: [], q: "", page: 1, before: null }, true)}
                  />
                }>
                {t("noCorrectiveActionsMatch")}
              </OcEmptyState>
            ) : list.loaded ? (
              <OcEmptyState variant="first-use" headingLevel={2}
                hint={canManageProgram
                  ? t("recordACorrectiveActionFromAnAudit")
                  : canReadProgramRecords
                    ? t("correctiveActionsSelectedInYourAuditEngagements")
                    : t("correctiveActionsAssignedToYouAppearHere")}
                action={canManageProgram ? (
                  <Button data-create-action="true" data-command-id="create-corrective-action" label={t("newCorrectiveAction")}
                    variant="secondary" onClick={onRecordNonconformity} />
                ) : undefined}>
                {t("noCorrectiveActionsRecorded")}
              </OcEmptyState>
            ) : null}
          </>
        )}

        <OverlayPresence value={activePeek}>
          {(active) => {
            const { previousId, nextId } = active;
            return (
              <NonconformityPeek
                access={access}
                nonconformityId={active.id}
                canManageProgram={canManageProgram}
                canUpdateNonconformity={canUpdateNonconformity}
                hasNavigation={active.hasNavigation}
                onPrevious={previousId
                  ? () => onNavigate({ peek: { kind: "nonconformity", id: previousId } }, { replace: true, settled: true })
                  : undefined}
                onNext={nextId
                  ? () => onNavigate({ peek: { kind: "nonconformity", id: nextId } }, { replace: true, settled: true })
                  : undefined}
                onClose={() => onNavigate({ peek: null }, { unwindPeek: true, settled: true })}
                fullHref={governanceHref({ ...route, nonconformityId: active.id })}
                onOpenFull={(id) => onNavigate({ nonconformityId: id, revision: null, engagementId: null, peek: null, tab: null })}
                onEdit={(id) => {
                  onNavigate({ peek: null }, { unwindPeek: true, settled: true });
                  onEditNonconformity(id);
                }}
                onReviewEffectiveness={(id) => {
                  onNavigate({ peek: null }, { unwindPeek: true, settled: true });
                  onReviewEffectiveness(id);
                }}
                onAccessChange={onAccessChange}
              />
            );
          }}
        </OverlayPresence>
        </ContentStack>
      </Page>
    </PageHostProvider>
  );
}
