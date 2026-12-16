import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, ItemLines, Page, PageFailure, Region, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { WorkspacePending } from "../WorkspaceFeedback";
import {
  entityTypeLabel,
  formatFrameworkText,
  formatObservationPeriod,
  importDisplayTitle,
  isFileContentLink,
  PROVENANCE_BOUNDARY_NOTE,
  reasonCodeLabel,
  sourcePlatformLabels,
  totalPreserved,
  totalUnresolved,
} from "./labels";
import { FindingsTable, SourceLinksTable } from "./MigrationTables";
import { migrationHref } from "./route";
import { MIGRATION_REPORT_PAGE_SIZE } from "./transport";
import { useMigrationReport } from "./useMigrations";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { Pager, RecordNotFound } from "../ui/states";

/**
 * DESIGN.md pattern 1 (record detail):
 * Persisted post-import report linking every migrated record to its source platform ID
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
  const toast = useActionToast();
  const [detailsOpen, setDetailsOpen] = useState(false);
  useEffect(() => {
    setDetailsOpen(false);
  }, [importId]);
  const title = vm.report ? importDisplayTitle(vm.report.import) : "Import report";
  useRecordTitle(title);

  const breadcrumbs = (
    <Breadcrumbs label="Import navigation">
      <BreadcrumbItem href={migrationHref({ kind: "list" })}>Import</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!importId || vm.status === "not_found") {
    return (
      <Page type="record" title="Import report" breadcrumbs={breadcrumbs}>
        <RecordNotFound title="Import report not found" description="This import report was not found in this workspace." />
      </Page>
    );
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="record" title="Import report" breadcrumbs={breadcrumbs}>
        <PageUnavailable back={{ href: migrationHref({ kind: "list" }), label: "Back to Import" }} />
      </Page>
    );
  }

  if (vm.status === "loading" && !vm.report) {
    return (
      <Page type="record" title="Import report" breadcrumbs={breadcrumbs}>
        <WorkspacePending view="migrations" />
      </Page>
    );
  }

  if (!vm.report) {
    return (
      <Page type="record" title="Import report" breadcrumbs={breadcrumbs}>
        <PageFailure
          kind="load"
          title="Could not load the import report"
          description="Try reading the report again."
          onRetry={vm.retry}
        />
      </Page>
    );
  }

  const { report } = vm;
  const summary = report.import;
  const platformLabel = sourcePlatformLabels[summary.sourcePlatform];
  const migratedCount = totalPreserved(summary.counts);
  const unresolvedCount = totalUnresolved(summary.counts);

  async function exportReportJson() {
    const complete = await vm.loadCompleteReport();
    if (!complete) return;
    const payload = JSON.stringify(
      {
        import: complete.import,
        sourceLinks: complete.sourceLinks,
        unresolvedItems: complete.unresolvedItems,
      },
      null,
      2,
    );
    const blob = new Blob([payload], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    try {
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `migration-report-${complete.import.id}.json`;
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
    } finally {
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
    }
    toast.done("Import report exported.");
  }

  const notice = report.alreadyImported ? (
    <Banner
      status="info"
      role="status"
      title="Existing import reused"
      description="This export had already been imported. Existing records were reused without creating duplicate evidence."
    />
  ) : undefined;

  const facts = (
    <Facts
      placement="page"
      items={[
        { label: "Status", value: <LifecycleText kind="migration" state={summary.status} /> },
        {
          label: "Imported by",
          value: <Person person={summary.importedBy} secondary={<DateText value={summary.importedAt} withTime />} inline />,
        },
        { label: "Observation period", value: formatObservationPeriod(summary.observationPeriod) },
        {
          label: "Summary",
          value: `${migratedCount === 1 ? "1 migrated" : `${migratedCount} migrated`} · ${unresolvedCount} unresolved`,
        },
        { label: "Archive fingerprint", value: <Identifier value={summary.archiveDigest} label="archive fingerprint" /> },
      ]}
    />
  );

  const detailFacts = [
    { label: "Source platform", value: platformLabel },
    ...(summary.sourceWorkspaceName ? [{ label: "Source workspace", value: summary.sourceWorkspaceName }] : []),
    { label: "Source workspace ID", value: <Identifier value={summary.sourceWorkspaceId} label="source workspace ID" /> },
    { label: "Archive fingerprint", value: <Identifier value={summary.archiveDigest} label="archive fingerprint" /> },
  ];

  const overlays = (
    <InfoDrawer
      title="Report details"
      subtitle={title}
      isOpen={detailsOpen}
      onClose={() => {
        setDetailsOpen(false);
        vm.clearExportError();
      }}
      isBusy={vm.exporting}
      footer={(
        <Button
          label="Export JSON"
          variant="secondary"
          isLoading={vm.exporting}
          isDisabled={vm.exporting}
          onClick={() => void exportReportJson()}
        />
      )}
    >
      <PeekBlock>
        {vm.exportError && (
          <Banner
            status="error"
            role="alert"
            collapsible={false}
            title="Could not export the import report"
            description="Some remaining pages could not be loaded."
            endContent={<Button label="Retry" variant="secondary" onClick={() => void exportReportJson()} />}
          />
        )}
        <Facts placement="peek" items={detailFacts} />
      </PeekBlock>

      {vm.detailSourceLinks.length > 0 && (
        <PeekBlock
          title="Migrated record identifiers"
          actions={(
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {`${vm.detailSourceLinks.length}${vm.hasMoreDetailLinks ? " shown" : ""}`}
            </Text>
          )}
        >
          <ContentStack>
            {vm.detailSourceLinks.map((link) => {
              const label = formatFrameworkText(
                link.sourceLabel.trim() || `${entityTypeLabel(link.targetEntityType)} #${link.targetId}`,
              );
              const fileLink = isFileContentLink(link.targetEntityType, link.sourceEntityType);
              return (
                <TightStack key={link.id}>
                  <WrittenText weight="semibold">{label}</WrittenText>
                  <Facts
                    placement="peek"
                    items={[
                      { label: "Source ID", value: <Identifier value={link.sourceId} label="source ID" /> },
                      ...(link.contentDigest ? [{
                        label: fileLink ? "File fingerprint" : "Content fingerprint",
                        value: (
                          <Identifier
                            value={link.contentDigest}
                            label={fileLink ? "file fingerprint" : "content fingerprint"}
                          />
                        ),
                      }] : []),
                    ]}
                  />
                </TightStack>
              );
            })}
          </ContentStack>
        </PeekBlock>
      )}

      {vm.detailUnresolvedItems.length > 0 && (
        <PeekBlock
          title="Unresolved item identifiers"
          actions={(
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {`${vm.detailUnresolvedItems.length}${vm.hasMoreDetailUnresolved ? " shown" : ""}`}
            </Text>
          )}
        >
          <ContentStack>
            {vm.detailUnresolvedItems.map((item) => {
              const label = formatFrameworkText(
                item.sourceLabel.trim() || entityTypeLabel(item.sourceEntityType),
              );
              return (
                <ItemLines key={item.id}>
                  <WrittenText weight="semibold">{label}</WrittenText>
                  <Text type="supporting" color="secondary">{reasonCodeLabel(item.reasonCode)}</Text>
                  <Identifier value={item.sourceId} label="source ID" />
                </ItemLines>
              );
            })}
          </ContentStack>
        </PeekBlock>
      )}
    </InfoDrawer>
  );

  return (
    <Page
      type="record"
      title={title}
      breadcrumbs={breadcrumbs}
      notice={notice}
      facts={facts}
      overlays={overlays}
      actions={(
        <>
          <Button label="Report details" variant="secondary" onClick={() => setDetailsOpen(true)} />
          <Button label="New import" variant="secondary" onClick={onStartNew} />
        </>
      )}
    >
      <Region
        title="Migrated records"
        meta={`${report.sourceLinks.length}${vm.linkPage > 1 || vm.hasMoreLinks ? " shown" : ""}`}
        description={`Each record created or reused in Open Compliance linked to its ${platformLabel} source ID.`}
      >
        {report.sourceLinks.length > 0 ? (
          <>
            <SourceLinksTable
              links={report.sourceLinks}
              sourcePlatform={summary.sourcePlatform}
              isBusy={vm.loadingLinks}
              pagination={vm.linkPage > 1 || vm.hasMoreLinks ? (
                <Pager
                  label="Migrated record pages"
                  page={vm.linkPage}
                  pageSize={MIGRATION_REPORT_PAGE_SIZE}
                  itemCount={report.sourceLinks.length}
                  hasMore={vm.hasMoreLinks}
                  isDisabled={vm.loadingLinks}
                  onChange={vm.goToLinksPage}
                />
              ) : undefined}
            />
            {vm.pagingError === "links" && (
              <PageFailure
                kind="load"
                title="Could not load more migrated records."
                onRetry={vm.retryLinksPage}
              />
            )}
          </>
        ) : (
          <EmptyState
            headingLevel={3}
            isCompact
            title="No migrated records"
            description="No controls, evidence documents, or policies were created or reused in this run."
          />
        )}
      </Region>

      <Region
        title="Unresolved items"
        meta={`${report.unresolvedItems.length}${vm.unresolvedPage > 1 || vm.hasMoreUnresolved ? " shown" : ""}`}
        description={PROVENANCE_BOUNDARY_NOTE}
      >
        {report.unresolvedItems.length > 0 ? (
          <>
            <FindingsTable
              items={report.unresolvedItems}
              ariaLabel="Unresolved items"
              showCategory
              isBusy={vm.loadingUnresolved}
              pagination={vm.unresolvedPage > 1 || vm.hasMoreUnresolved ? (
                <Pager
                  label="Unresolved item pages"
                  page={vm.unresolvedPage}
                  pageSize={MIGRATION_REPORT_PAGE_SIZE}
                  itemCount={report.unresolvedItems.length}
                  hasMore={vm.hasMoreUnresolved}
                  isDisabled={vm.loadingUnresolved}
                  onChange={vm.goToUnresolvedPage}
                />
              ) : undefined}
            />
            {vm.pagingError === "unresolved" && (
              <PageFailure
                kind="load"
                title="Could not load more unresolved items."
                onRetry={vm.retryUnresolvedPage}
              />
            )}
          </>
        ) : (
          <EmptyState
            headingLevel={3}
            isCompact
            title="No unresolved items"
            description="Every record, link, and file in this export carried over cleanly."
          />
        )}
      </Region>
    </Page>
  );
}
