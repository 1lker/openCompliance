import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, ItemLines, Page, Region, TightStack } from "../ui/layout";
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
import { useMigrationReport } from "./useMigrations";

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
      <Page type="record" title="Migration report" breadcrumbs={breadcrumbs}>
        <EmptyState
          headingLevel={2}
          title="Migration report unavailable"
          description="This migration report was not found in this workspace."
          actions={<Link href={migrationHref({ kind: "list" })} hasUnderline>Back to Migrations</Link>}
        />
      </Page>
    );
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="record" title="Migration report" breadcrumbs={breadcrumbs}>
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Migration report unavailable</Heading>}
          description="Could not confirm program management access for this workspace."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  if (vm.status === "loading" && !vm.report) {
    return (
      <Page type="record" title="Migration report" breadcrumbs={breadcrumbs}>
        <WorkspacePending view="migrations" />
      </Page>
    );
  }

  if (!vm.report) {
    return (
      <Page type="record" title="Migration report" breadcrumbs={breadcrumbs}>
        <Banner
          status="error"
          role="alert"
          title="Could not load the migration report"
          description="Try reading the report again."
          endContent={<Button label="Retry" variant="secondary" onClick={vm.retry} />}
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
    toast.done("Migration report exported.");
  }

  const notice = report.alreadyImported ? (
    <Banner
      status="info"
      role="status"
      title="Existing import reused."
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
            title="Could not export the migration report."
            description="Some remaining pages could not be loaded."
            endContent={<Button label="Retry" variant="secondary" onClick={() => void exportReportJson()} />}
          />
        )}
        <Facts placement="peek" items={detailFacts} />
      </PeekBlock>

      {report.sourceLinks.length > 0 && (
        <Region
          title="Migrated record identifiers"
          level={3}
          meta={`${report.sourceLinks.length}${report.nextAfterLinkId ? " shown" : ""}`}
        >
          <ContentStack>
            {report.sourceLinks.map((link) => {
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
        </Region>
      )}

      {report.unresolvedItems.length > 0 && (
        <Region
          title="Unresolved item identifiers"
          level={3}
          meta={`${report.unresolvedItems.length}${report.nextAfterUnresolvedId ? " shown" : ""}`}
        >
          <ContentStack>
            {report.unresolvedItems.map((item) => {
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
        </Region>
      )}
    </InfoDrawer>
  );

  return (
    <Page
      type="record"
      title={title}
      description={`Migrated records linked to their ${platformLabel} source IDs and every unresolved item.`}
      breadcrumbs={breadcrumbs}
      notice={notice}
      facts={facts}
      overlays={overlays}
      actions={(
        <>
          <Button label="Report details" variant="secondary" onClick={() => setDetailsOpen(true)} />
          <Button label="New migration" variant="secondary" onClick={onStartNew} />
        </>
      )}
    >
      <Region
        title="Migrated records"
        meta={`${report.sourceLinks.length}${report.nextAfterLinkId ? " shown" : ""}`}
        description={`Each record created or reused in Open Compliance linked to its ${platformLabel} source ID.`}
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
          <>
            <SourceLinksTable links={report.sourceLinks} sourcePlatform={summary.sourcePlatform} />
            {vm.pagingError === "links" && (
              <Banner
                status="error"
                role="alert"
                title="Could not load more migrated records."
                endContent={<Button label="Retry" variant="secondary" onClick={() => void vm.loadMoreLinks()} />}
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
          <>
            <FindingsTable items={report.unresolvedItems} ariaLabel="Unresolved items" showCategory />
            {vm.pagingError === "unresolved" && (
              <Banner
                status="error"
                role="alert"
                title="Could not load more unresolved items."
                endContent={<Button label="Retry" variant="secondary" onClick={() => void vm.loadMoreUnresolved()} />}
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
