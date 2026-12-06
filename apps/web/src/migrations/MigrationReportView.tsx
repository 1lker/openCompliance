import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import { PageHeader, PageHeaderActions, PageWithHeader } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import {
  formatObservationPeriod,
  importDisplayTitle,
  PROVENANCE_BOUNDARY_NOTE,
  totalPreserved,
  totalUnresolved,
} from "./labels";
import { FindingsTable, MigrationFacts, SourceLinksTable } from "./MigrationTables";
import { migrationHref } from "./route";
import { useMigrationReport } from "./useMigrations";

/**
 * DESIGN.md pattern 1 (record detail):
 * Persisted post-import report linking every migrated record to its CISO Assistant source ID
 * and stating the reason for every unresolved item.
 */
export default function MigrationReportView({
  access,
  importId,
  onStartNew,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  importId: string | null;
  onStartNew: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useMigrationReport(access, importId, onAccessChange);
  const title = vm.report ? importDisplayTitle(vm.report.import) : "Migration report";
  useRecordTitle(title);

  const breadcrumbs = (
    <Breadcrumbs label="Migration navigation">
      <BreadcrumbItem href={migrationHref({ kind: "list" })}>Migrations</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!importId || vm.status === "not_found") {
    return (
      <VStack gap={5}>
        <VStack gap={2}>
          {breadcrumbs}
          <PageHeader title="Migration report" />
        </VStack>
        <Panel layout="padded">
          <EmptyState
            headingLevel={2}
            title="Migration report unavailable"
            description="This migration report was not found in this workspace."
            actions={<Link href={migrationHref({ kind: "list" })} hasUnderline>Back to Migrations</Link>}
          />
        </Panel>
      </VStack>
    );
  }

  if (vm.status === "unavailable") {
    return (
      <VStack gap={5}>
        <VStack gap={2}>
          {breadcrumbs}
          <PageHeader title="Migration report" />
        </VStack>
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Migration report unavailable</Heading>}
          description="Could not confirm program management access for this workspace."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </VStack>
    );
  }

  if (vm.status === "loading" && !vm.report) {
    return (
      <VStack gap={5}>
        <VStack gap={2}>
          {breadcrumbs}
          <PageHeader title="Migration report" />
        </VStack>
        <WorkspacePending view="migrations" />
      </VStack>
    );
  }

  if (!vm.report) {
    return (
      <VStack gap={5}>
        <VStack gap={2}>
          {breadcrumbs}
          <PageHeader title="Migration report" />
        </VStack>
        <Banner
          status="error"
          role="alert"
          title="Could not load the migration report"
          description="Try reading the report again."
          endContent={<Button label="Retry" variant="secondary" onClick={vm.retry} />}
        />
      </VStack>
    );
  }

  const { report } = vm;
  const summary = report.import;
  const migratedCount = totalPreserved(summary.counts);
  const unresolvedCount = totalUnresolved(summary.counts);

  return (
    <VStack gap={5}>
      <VStack gap={2}>
        {breadcrumbs}
        <PageWithHeader
          header={{
            title,
            description: "Migrated records linked to their CISO Assistant source IDs and every unresolved item from this import.",
          }}
        >
          <PageHeaderActions>
            <Button label="New migration" variant="secondary" onClick={onStartNew} />
          </PageHeaderActions>
        </PageWithHeader>
      </VStack>

      {report.alreadyImported && (
        <Banner
          status="info"
          role="status"
          title="Existing import reused."
          description="This archive had already been imported. Existing records were reused without creating duplicate evidence."
        />
      )}

      <MigrationFacts>
        <MetadataListItem label="Status">
          <LifecycleText kind="migration" state={summary.status} />
        </MetadataListItem>
        <MetadataListItem label="Imported by">
          <Person person={summary.importedBy} secondary={<DateText value={summary.importedAt} withTime />} inline />
        </MetadataListItem>
        <MetadataListItem label="Observation period">
          {formatObservationPeriod(summary.observationPeriod)}
        </MetadataListItem>
        <MetadataListItem label="Summary">
          {`${migratedCount === 1 ? "1 migrated" : `${migratedCount} migrated`} · ${unresolvedCount} unresolved`}
        </MetadataListItem>
        <MetadataListItem label="Archive fingerprint">
          <Identifier value={summary.archiveDigest} label="archive fingerprint" />
        </MetadataListItem>
      </MigrationFacts>

      <Region
        title="Migrated records"
        meta={`${report.sourceLinks.length}${report.nextAfterLinkId ? " shown" : ""}`}
        description="Each record created or reused in Open Compliance linked to its CISO Assistant source ID."
        actions={report.nextAfterLinkId && vm.pagingError !== "links" ? (
          <Button
            label="Load more migrated records"
            variant="secondary"
            isLoading={vm.loadingLinks}
            onClick={() => void vm.loadMoreLinks()}
          />
        ) : undefined}
      >
        {report.sourceLinks.length > 0 ? (
          <VStack gap={3}>
            <SourceLinksTable links={report.sourceLinks} />
            {vm.pagingError === "links" && (
              <Banner
                status="error"
                role="alert"
                title="Could not load more migrated records."
                endContent={<Button label="Retry" variant="secondary" onClick={() => void vm.loadMoreLinks()} />}
              />
            )}
          </VStack>
        ) : (
          <Panel layout="padded">
            <EmptyState
              headingLevel={3}
              isCompact
              title="No migrated records"
              description="No controls, evidence documents, or policies were created or reused in this run."
            />
          </Panel>
        )}
      </Region>

      <Region
        title="Unresolved items"
        meta={`${report.unresolvedItems.length}${report.nextAfterUnresolvedId ? " shown" : ""}`}
        description={PROVENANCE_BOUNDARY_NOTE}
        actions={report.nextAfterUnresolvedId && vm.pagingError !== "unresolved" ? (
          <Button
            label="Load more unresolved items"
            variant="secondary"
            isLoading={vm.loadingUnresolved}
            onClick={() => void vm.loadMoreUnresolved()}
          />
        ) : undefined}
      >
        {report.unresolvedItems.length > 0 ? (
          <VStack gap={3}>
            <FindingsTable items={report.unresolvedItems} ariaLabel="Unresolved items" showCategory />
            {vm.pagingError === "unresolved" && (
              <Banner
                status="error"
                role="alert"
                title="Could not load more unresolved items."
                endContent={<Button label="Retry" variant="secondary" onClick={() => void vm.loadMoreUnresolved()} />}
              />
            )}
          </VStack>
        ) : (
          <Panel layout="padded">
            <EmptyState
              headingLevel={3}
              isCompact
              title="No unresolved items"
              description="Every record, link, and file in this archive carried over cleanly."
            />
          </Panel>
        )}
      </Region>
    </VStack>
  );
}
