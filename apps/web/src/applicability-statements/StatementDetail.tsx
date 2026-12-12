import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Facts, Page, PageFailure, Region } from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { useStatementDetail } from "./queries";
import { statementListHref, withStatementPeek } from "./route";
import StatementControlList from "./StatementControlList";
import StatementControlPeek from "./StatementControlPeek";
import StatementExportAction from "./StatementExportAction";
import type { Statement, StatementEntry } from "./transport";

/**
 * Dedicated applicability statement record page (IAN-290, DESIGN.md pattern 1):
 * breadcrumbs, `PageHeader` with `Export statement` as primary, frameless multi-column
 * `Facts` strip, and a controls `RegisterTable` with `Pagination`.
 */
export default function StatementDetail({
  access,
  statementId,
  initialStatement,
  onAccessChange,
  listHref,
  listLabel,
  breadcrumbs,
  search = "",
  controlPeekId = null,
  onNavigateSearch,
}: {
  access: WorkspaceAccess;
  statementId: string | null;
  initialStatement?: Statement;
  onAccessChange: (error?: ApiError) => void;
  listHref?: string;
  listLabel?: string;
  breadcrumbs?: ReactNode;
  search?: string;
  controlPeekId?: string | null;
  onNavigateSearch?: (nextSearch: string, options?: NavigateSearchOptions) => void;
}) {
  const detail = useStatementDetail(access, statementId, onAccessChange, initialStatement);
  const host = usePageHostContext();
  const heading = useRef<HTMLHeadingElement>(null);
  const focusedId = useRef<string | null>(null);
  const loaded = detail.data;
  const statement = loaded?.statement;
  const ready = Boolean(statement && !detail.unavailable && !detail.notFound);
  const resolvedListHref = listHref ?? statementListHref();
  const resolvedListLabel = listLabel ?? "Applicability statements";

  // Own the page header once the statement is loaded so the page has one h1 (the statement title).
  useOwnPageHeader(ready);
  useRecordTitle(ready ? statement?.title : undefined);

  useLayoutEffect(() => {
    if (ready && statement && focusedId.current !== statement.id) {
      focusedId.current = statement.id;
      heading.current?.focus();
    }
  }, [ready, statement]);

  const crumbs = (label: string) => breadcrumbs ?? (
    <Breadcrumbs label="Statement navigation">
      <BreadcrumbItem href={resolvedListHref}>{resolvedListLabel}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{label}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.unavailable) {
    return (
      <Page type="record" title="Statement" breadcrumbs={crumbs("Statement")}>
        <EmptyState
          title="Applicability statements unavailable"
          description="Recheck access to reload, or ask a workspace administrator to confirm your access."
          headingLevel={2}
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  if (detail.notFound) {
    return (
      <Page type="record" title="Statement" breadcrumbs={crumbs("Statement")}>
        <EmptyState
          title="Statement not found"
          headingLevel={2}
          description={`It may not exist in this workspace. Choose a statement from ${resolvedListLabel}.`}
          actions={<Button label="Back to statements" variant="secondary" href={resolvedListHref} />}
        />
      </Page>
    );
  }

  if (!loaded || !statement) {
    if (detail.failure) {
      return (
        <Page type="record" title="Statement" breadcrumbs={crumbs("Statement")}>
          <PageFailure
            kind="load"
            title="Could not load this statement."
            onRetry={detail.retry}
          />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={crumbs("Statement")}
          />
          <PageSkeleton kind="record" label="Loading applicability statement" />
        </ContentStack>
      </Page>
    );
  }

  const pageCount = loaded.items.length;
  const start = pageCount > 0 ? loaded.pageStart + 1 : 0;
  const end = loaded.pageStart + pageCount;
  const isPaged = detail.page > 1 || detail.hasMore || loaded.pageStart > 0 || loaded.nextBefore !== null;
  const controlsMeta = isPaged
    ? `Showing ${start}–${end} of ${statement.entryCount} ${statement.entryCount === 1 ? "control" : "controls"}`
    : undefined;

  const peekIndex = controlPeekId ? loaded.items.findIndex((item) => item.controlId === controlPeekId) : -1;
  const peekedEntry = peekIndex >= 0 ? loaded.items[peekIndex] : undefined;
  const previousControlId = peekIndex > 0 ? loaded.items[peekIndex - 1]?.controlId : undefined;
  const nextControlId = peekIndex >= 0 && peekIndex < loaded.items.length - 1 ? loaded.items[peekIndex + 1]?.controlId : undefined;

  function openControlPeek(entry: StatementEntry) {
    if (!onNavigateSearch) return;
    onNavigateSearch(withStatementPeek(search, `control:${entry.controlId}`), {
      replace: Boolean(controlPeekId),
      settled: true,
    });
  }

  function stepControlPeek(nextId: string) {
    if (!onNavigateSearch) return;
    onNavigateSearch(withStatementPeek(search, `control:${nextId}`), { replace: true, settled: true });
  }

  function closeControlPeek() {
    if (!onNavigateSearch) return;
    onNavigateSearch(withStatementPeek(search, null), { unwindPeek: true, settled: true });
  }

  const facts = (
    <Facts placement="page">
      <MetadataListItem label="Recorded by">
        {statement.createdBy
          ? <Person person={statement.createdBy} />
          : <Text color="secondary">{UNKNOWN_MEMBER_LABEL}</Text>}
      </MetadataListItem>
      <MetadataListItem label="Recorded">
        <DateText value={statement.createdAt} withTime />
      </MetadataListItem>
      <MetadataListItem label="Controls">
        <Text hasTabularNumbers>{statement.entryCount} {statement.entryCount === 1 ? "control" : "controls"}</Text>
      </MetadataListItem>
    </Facts>
  );

  const overlays = (
    <OverlayPresence
      value={controlPeekId ? {
        controlId: controlPeekId,
        revision: peekedEntry?.controlRevision,
        previousControlId,
        nextControlId,
        hasNavigation: peekIndex >= 0 && loaded.items.length > 1,
      } : null}
    >
      {(active) => (
        <StatementControlPeek
          access={access}
          controlId={active.controlId}
          revision={active.revision}
          originLabel={statement.title}
          focusKey={`control:${active.controlId}`}
          onPrevious={active.previousControlId ? () => stepControlPeek(active.previousControlId!) : undefined}
          onNext={active.nextControlId ? () => stepControlPeek(active.nextControlId!) : undefined}
          hasNavigation={active.hasNavigation}
          onClose={closeControlPeek}
        />
      )}
    </OverlayPresence>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(statement.title)}
      title={statement.title}
      headingRef={heading}
      primaryAction={(
        <StatementExportAction
          access={access}
          statement={statement}
          entries={detail.knownEntries}
          onAccessError={detail.rejectScope}
        />
      )}
      facts={facts}
      overlays={overlays}
    >
      <Region title="Controls" meta={controlsMeta}>
        {detail.failure && (
          <PageFailure
            kind={detail.page === 1 ? "refresh" : "load"}
            announcement="alert"
            title={detail.page === 1 ? "Could not refresh statement controls." : "Could not load older statement controls."}
            description={detail.page === 1 && detail.loadedAt ? undefined : "Showing the last loaded page."}
            loadedAt={detail.page === 1 ? detail.loadedAt : undefined}
            onRetry={detail.retry}
          />
        )}
        <StatementControlList
          entries={loaded.items}
          total={statement.entryCount}
          showCount={false}
          controlHref={(entry) => controlRecordHref(entry.controlId, { revision: entry.controlRevision })}
          onOpenControl={onNavigateSearch ? openControlPeek : undefined}
          activeControlId={controlPeekId}
          originLabel={statement.title}
          pagination={isPaged ? (
            <Pagination
              variant="none"
              label="Statement control pages"
              page={detail.page}
              hasMore={detail.hasMore}
              isDisabled={!detail.settled}
              onChange={detail.goTo}
            />
          ) : undefined}
        />
      </Region>
    </Page>
  );
}
