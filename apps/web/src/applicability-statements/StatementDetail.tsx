import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Facts, Page, Region } from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { useStatementDetail } from "./queries";
import { statementListHref } from "./route";
import StatementControlList from "./StatementControlList";
import StatementExportAction from "./StatementExportAction";
import type { Statement } from "./transport";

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
}: {
  access: WorkspaceAccess;
  statementId: string | null;
  initialStatement?: Statement;
  onAccessChange: (error?: ApiError) => void;
  listHref?: string;
  listLabel?: string;
  breadcrumbs?: ReactNode;
}) {
  const detail = useStatementDetail(access, statementId, onAccessChange, initialStatement);
  const host = usePageHostContext();
  const heading = useRef<HTMLHeadingElement>(null);
  const focusedId = useRef<string | null>(null);
  const loaded = detail.data;
  const statement = loaded?.statement;
  const ready = Boolean(statement && !detail.unavailable && !detail.notFound);
  const resolvedListHref = listHref ?? statementListHref();
  const resolvedListLabel = listLabel ?? "Statement of Applicability";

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
          <Banner
            status="error"
            role="alert"
            title="Could not load this statement."
            endContent={<Button label="Retry" variant="secondary" onClick={detail.retry} />}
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
  const controlsMeta = detail.page > 1 || detail.hasMore || loaded.pageStart > 0 || loaded.nextBefore !== null
    ? `Showing ${start}–${end} of ${statement.entryCount} ${statement.entryCount === 1 ? "control" : "controls"}`
    : `${statement.entryCount} ${statement.entryCount === 1 ? "control" : "controls"}`;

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
    >
      <Region title="Controls" meta={controlsMeta}>
        {detail.failure && (
          <Banner
            status="error"
            role="alert"
            title={detail.page === 1 ? "Could not refresh statement controls." : "Could not load older statement controls."}
            description="Showing the last loaded page."
            endContent={<Button label="Retry" variant="secondary" onClick={detail.retry} />}
          />
        )}
        <StatementControlList
          entries={loaded.items}
          total={statement.entryCount}
          showCount={false}
          pagination={(detail.page > 1 || detail.hasMore || loaded.pageStart > 0 || loaded.nextBefore !== null) ? (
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
