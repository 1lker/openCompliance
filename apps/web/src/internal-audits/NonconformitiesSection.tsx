import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { BoardView, type BoardColumn } from "../ui/layout/BoardView";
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
import { NO_OWNER_LABEL, PersonFact, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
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
  SEVERITY_LABELS,
} from "./constants";
import { useNonconformityOwnerSave } from "./ownerSave";
import { governanceKeys, nonconformityDetailQuery, useGovernancePagedList } from "./queries";
import { governanceHref, nonconformityHref, type GovernanceRoute } from "./route";
import { correctiveDueFact, SeverityFact } from "./rowFacts";
import { NonconformityStatusText } from "./StatusBadges";
import { PREVIEW_CORRECTIVE_ACTIONS } from "./previewFixtures";
import { listNonconformities } from "./transport";
import type { Nonconformity, NonconformitySourceKind, NonconformityStatus } from "./types";

const STATUS_OPTIONS = (Object.keys(NONCONFORMITY_STATUS_LABELS) as NonconformityStatus[]).map((value) => ({
  value,
  label: NONCONFORMITY_STATUS_LABELS[value],
}));

const BOARD_ORDER: readonly NonconformityStatus[] = ["open", "action_completed", "closed"];
const BOARD_HINTS: Record<NonconformityStatus, string> = {
  open: "Correction and root cause under way",
  action_completed: "Waiting for an effectiveness review",
  closed: "Reviewed as effective",
};

const SOURCE_OPTIONS = (Object.keys(NONCONFORMITY_SOURCE_LABELS) as NonconformitySourceKind[]).map((value) => ({
  value,
  label: NONCONFORMITY_SOURCE_LABELS[value],
}));

function ownerLabel(nc: Nonconformity): string {
  return nc.owner ? personName(nc.owner) : nc.ownerMemberId ? UNKNOWN_MEMBER_LABEL : NO_OWNER_LABEL;
}

/** The owner as one fact on a meta line: the name, and "left the workspace" when an operator's view says so. */
function ownerFact(nc: Nonconformity): ReactNode {
  return nc.ownerMemberId && !nc.owner ? UNKNOWN_MEMBER_LABEL : <PersonFact key="owner" person={nc.owner} />;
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
  onOpenFull: (id: string) => void;
  onEdit: (id: string) => void;
  onReviewEffectiveness: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const detailQuery = useQuery(nonconformityDetailQuery(access, nonconformityId));
  const ownerSave = useNonconformityOwnerSave(access);

  const detail = detailQuery.data;
  const nc = detail?.nonconformity;
  const fullHref = nonconformityHref(nonconformityId);
  const open = nc ? nc.status !== "closed" : false;
  const canEdit = Boolean(
    nc && open && (canManageProgram || (canUpdateNonconformity && nc.ownerMemberId === access.memberId)),
  );
  const promoteEffectiveness = Boolean(
    nc && open && canManageProgram && isReadyForEffectivenessReview(access.memberId, nc),
  );

  return (
    <PeekPanel
      title={nc?.title ?? "Corrective action"}
      subtitle={nc ? `NC-${nc.id} · Revision ${nc.revision}` : undefined}
      isOpen
      focusKey={nonconformityId}
      hasNavigation={hasNavigation}
      onPrevious={onPrevious}
      onNext={onNext}
      onClose={onClose}
      footer={nc ? (
        <>
          <Button
            label="Open full record"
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
              label="Record effectiveness review"
              variant="primary"
              onClick={() => onReviewEffectiveness(nc.id)}
            />
          ) : canEdit ? (
            <Button
              label="Edit details"
              variant="primary"
              onClick={() => onEdit(nc.id)}
            />
          ) : null}
        </>
      ) : undefined}
    >
      {detailQuery.isLoading && !detail ? (
        <PeekSkeleton label="Loading corrective action" />
      ) : detailQuery.isError && !detail ? (
        <PageFailure
          kind="load"
          title="Could not load corrective action"
          description="It may not exist or may not be shared with you."
          onRetry={() => void detailQuery.refetch()}
        />
      ) : detail && nc ? (
        <>
          <ContentStack>
            <NonconformityStatusText status={nc.status} />
            <Facts placement="peek">
              <MetadataListItem label="Source">
                <Text>{NONCONFORMITY_SOURCE_LABELS[nc.sourceKind]}</Text>
              </MetadataListItem>
              <MetadataListItem label="Severity">
                <Text>{SEVERITY_LABELS[nc.severity]}</Text>
              </MetadataListItem>
              <MetadataListItem label="Owner">
                <OwnerField
                  access={access}
                  owner={nc.owner}
                  canChange={canManageProgram && open}
                  onSave={(memberId, requestId) => ownerSave.save(nc, memberId, requestId)}
                  onReload={() => ownerSave.reload(nc.id)}
                  onAuthFailure={onAccessChange}
                />
              </MetadataListItem>
              <MetadataListItem label="Due date">
                {nc.status === "closed"
                  ? <DateText value={nc.dueOn} />
                  : <DueText date={nc.dueOn} state={nc.overdue ? "overdue" : "none"} />}
              </MetadataListItem>
              <MetadataListItem label="Effectiveness reviews">
                <Text hasTabularNumbers>{detail.effectivenessReviews.length}</Text>
              </MetadataListItem>
            </Facts>
          </ContentStack>
          <PeekBlock title="Description">
            <WrittenText as="p">{nc.description}</WrittenText>
          </PeekBlock>
          {nc.correctiveAction && (
            <PeekBlock title="Corrective action">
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
      href={narrow ? nonconformityHref(nc.id) : governanceHref({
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
    header: "Corrective action",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (nc) => (
      <RowSummary
        title={titleLink(nc)}
        status={<NonconformityStatusText status={nc.status} />}
        meta={(
          <InlineFacts
            items={[
              `NC-${nc.id}`,
              <SeverityFact key="severity" severity={nc.severity} />,
              ownerFact(nc),
            ]}
          />
        )}
        date={correctiveDueFact(nc)}
      />
    ),
  }];

  const isBoard = route.layout === "board";
  // PREVIEW (catalog 16): a dragged card only moves on screen; nothing is saved.
  const [movedTo, setMovedTo] = useState<Record<string, NonconformityStatus>>({});
  const boardColumns = useMemo<BoardColumn<Nonconformity>[]>(() => {
    const records = [...list.items, ...PREVIEW_CORRECTIVE_ACTIONS.filter(filterByFacets)]
      .map((nc): Nonconformity => {
        const moved = movedTo[nc.id];
        return moved ? { ...nc, status: moved } : nc;
      });
    return BOARD_ORDER
      .filter((status) => route.status.length === 0 || route.status.includes(status))
      .map((status) => ({
        key: status,
        label: NONCONFORMITY_STATUS_LABELS[status],
        title: <NonconformityStatusText status={status} />,
        hint: BOARD_HINTS[status],
        items: records.filter((nc) => nc.status === status),
      }));
  }, [filterByFacets, list.items, movedTo, route.status]);

  const hasFilters = route.status.length > 0 || route.source.length > 0 || Boolean(route.q.trim());
  const statusSummary = !list.loaded
    ? "Loading corrective actions"
    : list.isDraining
      ? (list.isSearching ? "Searching corrective actions" : "Loading corrective action page")
      : list.totalCount > list.items.length && list.rangeStart > 0
        ? `${list.rangeStart}–${list.rangeEnd} of ${list.totalCount} corrective actions`
        : `${list.totalCount} ${list.totalCount === 1 ? "corrective action" : "corrective actions"}${
          route.layout === "board" ? ` · ${PREVIEW_CORRECTIVE_ACTIONS.length} sample cards` : ""}`;

  const filterBar = (
    <FilterBar count={narrow ? <VisuallyHidden role="status">{statusSummary}</VisuallyHidden> : statusSummary}>
      <TextInput
        label="Search corrective actions"
        isLabelHidden
        placeholder="Search corrective actions"
        type="search"
        value={route.q}
        onChange={(q) => onNavigate({ q, page: 1, before: null }, true)}
      />
      <MultiSelector
        label="Status"
        isLabelHidden
        placeholder="Status"
        hasClear
        options={STATUS_OPTIONS}
        value={route.status}
        onChange={(values) => onNavigate({ status: values, page: 1, before: null }, true)}
      />
      <MultiSelector
        label="Source"
        isLabelHidden
        placeholder="Source"
        hasClear
        options={SOURCE_OPTIONS}
        value={route.source}
        onChange={(values) => onNavigate({ source: values, page: 1, before: null }, true)}
      />
      <SegmentedControl
        label="Layout"
        value={route.layout}
        onChange={(value) => onNavigate({ layout: value === "board" ? "board" : "list", page: 1 }, true)}
      >
        <SegmentedControlItem value="list" label="List" />
        <SegmentedControlItem value="board" label="Board" />
      </SegmentedControl>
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
            title="Corrective actions are not available in this workspace"
          />
        ) : (
          <>
            {list.status === "error" && (
              <PageFailure
                kind={list.loaded ? "refresh" : "load"}
                announcement="alert"
                title="Corrective actions could not be loaded"
                description={list.loaded ? "Showing the last loaded list." : undefined}
                onRetry={list.retry}
              />
            )}

            {(!list.loaded && list.busy) || (list.isDraining && list.items.length === 0) ? (
              <RegionSkeleton label="Loading corrective actions" rows={3} />
            ) : isBoard ? (
              <BoardView
                aria-label="Corrective actions by status"
                columns={boardColumns}
                getKey={(nc) => nc.id}
                onMove={(id, to) => setMovedTo((current) => ({ ...current, [id]: to as NonconformityStatus }))}
                renderCard={(nc) => ({
                  title: titleLink(nc),
                  isCurrent: peekId === nc.id,
                  meta: (
                    <InlineFacts
                      items={[`NC-${nc.id}`, <SeverityFact key="severity" severity={nc.severity} />, NONCONFORMITY_SOURCE_LABELS[nc.sourceKind]]}
                    />
                  ),
                  footer: (
                    <>
                      <Text type="supporting" color="secondary">{ownerFact(nc)}</Text>
                      <Text type="supporting" color="secondary">{correctiveDueFact(nc)}</Text>
                    </>
                  ),
                })}
              />
            ) : list.items.length > 0 ? (
              <RegisterTable
                kind="records"
                aria-label="Corrective actions"
                aria-busy={list.busy}
                data={list.items}
                idKey="id"
                columns={columns}
                isOneColumnList
                recentlySavedRowId={recentlySavedRowId}
                onRecentlySavedEnd={onRecentlySavedEnd}
                pagination={(route.page > 1 || list.hasMore) ? (
                  <Pagination
                    label="Corrective action pages"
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
                title="No corrective actions on this page"
                description="The register changed since this page was read."
                actions={<Button label="Go to first page" variant="secondary" onClick={() => onNavigate({ page: 1 })} />}
              />
            ) : list.loaded && hasFilters ? (
              <EmptyState
                headingLevel={2}
                title="No corrective actions match"
                description="Change or clear the filters to see more corrective actions."
                actions={
                  <Button
                    label="Clear filters"
                    variant="secondary"
                    onClick={() => onNavigate({ status: [], source: [], q: "", page: 1, before: null }, true)}
                  />
                }
              />
            ) : list.loaded ? (
              <EmptyState
                headingLevel={2}
                title="No corrective actions recorded"
                description={canManageProgram
                  ? "Record a corrective action from an audit finding, engagement exception, incident, or failed check."
                  : canReadProgramRecords
                    ? "Corrective actions selected in your audit engagements appear here."
                    : "Corrective actions assigned to you appear here."}
                actions={canManageProgram ? <Button label="New corrective action" variant="secondary" onClick={onRecordNonconformity} /> : undefined}
              />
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
