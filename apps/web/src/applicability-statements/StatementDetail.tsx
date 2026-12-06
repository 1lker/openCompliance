import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { useLayoutEffect, useRef } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { PageHeader } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { Region } from "../ui/Region";
import { useStatementDetail } from "./queries";
import { statementListHref } from "./route";
import StatementControlList from "./StatementControlList";
import StatementExportAction from "./StatementExportAction";
import type { Statement } from "./transport";

const NARROW_QUERY = "(width < 40rem)";

function RecordSkeleton() {
  return (
    <VStack gap={4} aria-busy="true" aria-label="Loading applicability statement">
      <Skeleton width="45%" height="var(--spacing-8)" />
      <Skeleton width="100%" height="var(--spacing-12)" />
      <VStack gap={2}>
        <Skeleton width="100%" height="var(--spacing-10)" />
        <Skeleton width="100%" height="var(--spacing-10)" />
        <Skeleton width="100%" height="var(--spacing-10)" />
      </VStack>
    </VStack>
  );
}

/**
 * Dedicated applicability statement record page (IAN-290, DESIGN.md pattern 1):
 * breadcrumbs, `PageHeader` with `Export statement` as primary, one framed horizontal
 * `MetadataList` facts strip, and a compact controls `Table` with `Pagination`.
 */
export default function StatementDetail({
  access, statementId, initialStatement, onAccessChange,
}: {
  access: WorkspaceAccess;
  statementId: string | null;
  initialStatement?: Statement;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useMediaQuery(NARROW_QUERY);
  const detail = useStatementDetail(access, statementId, onAccessChange, initialStatement);
  const heading = useRef<HTMLHeadingElement>(null);
  const focusedId = useRef<string | null>(null);
  const loaded = detail.data;
  const statement = loaded?.statement;
  const ready = Boolean(statement && !detail.unavailable && !detail.notFound);

  // Own the page header once the statement is loaded so the page has one h1 (the statement title).
  useOwnPageHeader(ready);
  useRecordTitle(ready ? statement?.title : undefined);

  useLayoutEffect(() => {
    if (ready && statement && focusedId.current !== statement.id) {
      focusedId.current = statement.id;
      heading.current?.focus();
    }
  }, [ready, statement]);

  const crumbs = (label: string) => (
    <Breadcrumbs label="Statement navigation">
      <BreadcrumbItem href={statementListHref()}>Statement of Applicability</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{label}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.unavailable) {
    return (
      <VStack gap={4}>
        {crumbs("Statement")}
        <EmptyState
          title="Applicability statements unavailable"
          headingLevel={2}
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </VStack>
    );
  }

  if (detail.notFound) {
    return (
      <VStack gap={4}>
        {crumbs("Statement")}
        <EmptyState
          title="Statement not found"
          headingLevel={2}
          description="It may not exist in this workspace. Choose a statement from Statement of Applicability."
          actions={<Button label="Back to statements" variant="secondary" href={statementListHref()} />}
        />
      </VStack>
    );
  }

  if (!loaded || !statement) {
    return (
      <VStack gap={4}>
        {crumbs("Statement")}
        {detail.failure ? (
          <Banner
            status="error"
            role="alert"
            title="Could not load this statement."
            endContent={<Button label="Retry" variant="secondary" onClick={detail.retry} />}
          />
        ) : (
          <RecordSkeleton />
        )}
      </VStack>
    );
  }

  const pageCount = loaded.items.length;
  const start = pageCount > 0 ? loaded.pageStart + 1 : 0;
  const end = loaded.pageStart + pageCount;
  const controlsMeta = detail.page > 1 || detail.hasMore || loaded.pageStart > 0 || loaded.nextBefore !== null
    ? `Showing ${start}–${end} of ${statement.entryCount} ${statement.entryCount === 1 ? "control" : "controls"}`
    : `${statement.entryCount} ${statement.entryCount === 1 ? "control" : "controls"}`;

  return (
    <VStack gap={5}>
      {crumbs(statement.title)}
      <PageHeader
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
      />
      <Panel>
        <MetadataList
          orientation={narrow ? "vertical" : "horizontal"}
          columns={narrow ? undefined : "multi"}
          label={narrow ? { position: "top" } : undefined}
        >
          <MetadataListItem label="Recorded by">
            {statement.createdBy
              ? <Person person={statement.createdBy} />
              : <Text color="secondary">{UNKNOWN_MEMBER_LABEL}</Text>}
          </MetadataListItem>
          <MetadataListItem label="Recorded">
            <Text className="oc-whole-times"><DateText value={statement.createdAt} withTime /></Text>
          </MetadataListItem>
          <MetadataListItem label="Controls">
            <Text hasTabularNumbers>{statement.entryCount} {statement.entryCount === 1 ? "control" : "controls"}</Text>
          </MetadataListItem>
        </MetadataList>
      </Panel>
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
        <StatementControlList entries={loaded.items} total={statement.entryCount} showCount={false} />
        {(detail.page > 1 || detail.hasMore || loaded.pageStart > 0 || loaded.nextBefore !== null) && (
          <Pagination
            variant="none"
            label="Statement control pages"
            page={detail.page}
            hasMore={detail.hasMore}
            isDisabled={!detail.settled}
            onChange={detail.goTo}
          />
        )}
      </Region>
    </VStack>
  );
}
