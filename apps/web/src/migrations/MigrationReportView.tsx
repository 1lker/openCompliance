import { formatInlineCount } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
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
import { ContentStack, Facts, ItemLines, Page, PageFailure, Region, RowSection, RowSections, TightStack } from "../ui/layout";
import { OutcomePanel } from "../ui/layout/OutcomePanel";
import { SegmentedBar } from "../ui/SegmentedBar";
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
  reasonCodeLabel,
  sourcePlatformLabels,
} from "./display";
import { isFileContentLink, totalPreserved, totalUnresolved, UNRESOLVED_GROUPS } from "./labels";
import { FindingsTable, SourceLinksTable } from "./MigrationTables";
import { migrationHref } from "./route";
import { MIGRATION_REPORT_PAGE_SIZE } from "./transport";
import { useMigrationReport } from "./useMigrations";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { Pager, RecordNotFound } from "../ui/states";
import { saveBlob } from "../shared/download";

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
  const { t } = useTranslation("workspace-admin");
  const shown = (count: number, partial: boolean) => partial
    ? t("migrations.shown", { number: formatInlineCount(count) })
    : formatInlineCount(count);
  const vm = useMigrationReport(access, importId, onAccessChange);
  const toast = useActionToast();
  const [detailsOpen, setDetailsOpen] = useState(false);
  useEffect(() => {
    setDetailsOpen(false);
  }, [importId]);
  const title = vm.report ? importDisplayTitle(vm.report.import) : t("migrations.report");
  useRecordTitle(title);

  const breadcrumbs = (
    <Breadcrumbs label={t("migrations.navigation")}>
      <BreadcrumbItem href={migrationHref({ kind: "list" })}>{t("migrations.import")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!importId || vm.status === "not_found") {
    return (
      <Page type="record" title={t("migrations.report")} breadcrumbs={breadcrumbs}>
        <RecordNotFound
          title={t("migrations.notFound")}
          description={t("migrations.notHere")}
          back={{ href: migrationHref({ kind: "list" }), label: t("migrations.backToImport") }}
        />
      </Page>
    );
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="record" title={t("migrations.report")} breadcrumbs={breadcrumbs}>
        <PageUnavailable back={{ href: migrationHref({ kind: "list" }), label: t("migrations.backToImport") }} />
      </Page>
    );
  }

  if (vm.status === "loading" && !vm.report) {
    return (
      <Page type="record" title={t("migrations.report")} breadcrumbs={breadcrumbs}>
        <WorkspacePending view="migrations" />
      </Page>
    );
  }

  if (!vm.report) {
    return (
      <Page type="record" title={t("migrations.report")} breadcrumbs={breadcrumbs}>
        <PageFailure
          kind="load"
          title={t("migrations.loadFailed")}
          description={t("migrations.retryRead")}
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
    saveBlob(blob, `migration-report-${complete.import.id}.json`);
    toast.done(t("migrations.exported"));
  }

  const notice = report.alreadyImported ? (
    <Banner
      status="info"
      role="status"
      title={t("migrations.reused")}
      description={t("migrations.reusedHint")}
    />
  ) : undefined;

  const facts = (
    <Facts
      placement="page"
      items={[
        { label: t("migrations.status"), value: <LifecycleText kind="migration" state={summary.status} /> },
        {
          label: t("migrations.importedBy"),
          value: <Person person={summary.importedBy} secondary={<DateText value={summary.importedAt} withTime />} inline />,
        },
        { label: t("migrations.period"), value: formatObservationPeriod(summary.observationPeriod) },
        {
          label: t("migrations.summary"),
          value: t("migrations.counts", { migrated: formatInlineCount(migratedCount), unresolved: formatInlineCount(unresolvedCount) }),
        },
        { label: t("migrations.archivePrint"), value: <Identifier value={summary.archiveDigest} label={t("migrations.archiveLabel")} /> },
      ]}
    />
  );

  const detailFacts = [
    { label: t("migrations.platform"), value: platformLabel },
    ...(summary.sourceWorkspaceName ? [{ label: t("migrations.workspace"), value: summary.sourceWorkspaceName }] : []),
    { label: t("migrations.workspaceId"), value: <Identifier value={summary.sourceWorkspaceId} label={t("migrations.workspaceLabel")} /> },
    { label: t("migrations.archivePrint"), value: <Identifier value={summary.archiveDigest} label={t("migrations.archiveLabel")} /> },
  ];

  const overlays = (
    <InfoDrawer
      title={t("migrations.detailsTitle")}
      subtitle={title}
      isOpen={detailsOpen}
      onClose={() => {
        setDetailsOpen(false);
        vm.clearExportError();
      }}
      isBusy={vm.exporting}
      footer={(
        <Button
          label={t("migrations.export")}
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
            title={t("migrations.exportFailed")}
            description={t("migrations.remainingFailed")}
            endContent={<Button label={t("migrations.retry")} variant="secondary" onClick={() => void exportReportJson()} />}
          />
        )}
        <Facts placement="peek" items={detailFacts} />
      </PeekBlock>

      {vm.detailSourceLinks.length > 0 && (
        <PeekBlock
          title={t("migrations.recordIds")}
          actions={(
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {shown(vm.detailSourceLinks.length, vm.hasMoreDetailLinks)}
            </Text>
          )}
        >
          <ContentStack>
            {vm.detailSourceLinks.map((link) => {
              const label = formatFrameworkText(
                link.sourceLabel.trim() || t("migrations.recordId", { type: entityTypeLabel(link.targetEntityType), id: link.targetId }),
              );
              const fileLink = isFileContentLink(link.targetEntityType, link.sourceEntityType);
              return (
                <TightStack key={link.id}>
                  <WrittenText weight="semibold">{label}</WrittenText>
                  <Facts
                    placement="peek"
                    items={[
                      { label: t("migrations.sourceId"), value: <Identifier value={link.sourceId} label={t("migrations.sourceLabel")} /> },
                      ...(link.contentDigest ? [{
                        label: fileLink ? t("migrations.filePrint") : t("migrations.contentPrint"),
                        value: (
                          <Identifier
                            value={link.contentDigest}
                            label={fileLink ? t("migrations.fileLabel") : t("migrations.contentLabel")}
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
          title={t("migrations.unresolvedIds")}
          actions={(
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {shown(vm.detailUnresolvedItems.length, vm.hasMoreDetailUnresolved)}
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
                  <Identifier value={item.sourceId} label={t("migrations.sourceLabel")} />
                </ItemLines>
              );
            })}
          </ContentStack>
        </PeekBlock>
      )}
    </InfoDrawer>
  );

  const migratedSentence = migratedCount > 0
    ? t("migrations.openMigrated", { count: migratedCount, number: formatInlineCount(migratedCount) })
    : t("migrations.openNoRecords");

  const migrated = (
    <Region
      title={t("migrations.migrated")}
      meta={shown(report.sourceLinks.length, vm.linkPage > 1 || vm.hasMoreLinks)}
      description={t("migrations.recordHint", { platform: platformLabel })}
    >
      {report.sourceLinks.length > 0 ? (
        <>
          <SourceLinksTable
            links={report.sourceLinks}
            sourcePlatform={summary.sourcePlatform}
            isBusy={vm.loadingLinks}
            pagination={vm.linkPage > 1 || vm.hasMoreLinks ? (
              <Pager
                label={t("migrations.recordPages")}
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
              title={t("migrations.moreFailed")}
              onRetry={vm.retryLinksPage}
            />
          )}
        </>
      ) : (
        <EmptyState
          headingLevel={3}
          isCompact
          title={t("migrations.noMigrated")}
          description={t("migrations.noMigratedHint")}
        />
      )}
    </Region>
  );

  const unresolved = (
    <Region
      title={t("migrations.unresolved")}
      meta={shown(report.unresolvedItems.length, vm.unresolvedPage > 1 || vm.hasMoreUnresolved)}
      description={t("migrations.boundary")}
    >
      {report.unresolvedItems.length > 0 ? (
        <>
          <RowSections>
            {UNRESOLVED_GROUPS.map((group) => {
              const items = report.unresolvedItems.filter((item) => group.categories.some((category) => category === item.category));
              return items.length > 0 && (
                // On one page of several the group's rows are only part of it, so its count is the import's own.
                <RowSection key={group.key} label={t(group.label)} count={summary.counts[group.key]}>
                  {/* A group of one category has it as its heading, so its rows do not repeat it. */}
                  <FindingsTable items={items} ariaLabel={t(group.label)} showCategory={group.categories.length > 1} isBusy={vm.loadingUnresolved} />
                </RowSection>
              );
            })}
          </RowSections>
          {(vm.unresolvedPage > 1 || vm.hasMoreUnresolved) && (
            <Pager
              label={t("migrations.unresolvedPages")}
              page={vm.unresolvedPage}
              pageSize={MIGRATION_REPORT_PAGE_SIZE}
              itemCount={report.unresolvedItems.length}
              hasMore={vm.hasMoreUnresolved}
              isDisabled={vm.loadingUnresolved}
              onChange={vm.goToUnresolvedPage}
            />
          )}
          {vm.pagingError === "unresolved" && (
            <PageFailure
              kind="load"
              title={t("migrations.unresolvedFailed")}
              onRetry={vm.retryUnresolvedPage}
            />
          )}
        </>
      ) : (
        <EmptyState
          headingLevel={3}
          isCompact
          title={t("migrations.noUnresolved")}
          description={t("migrations.clean")}
        />
      )}
    </Region>
  );

  return (
    <Page
      type="record"
      title={title}
      breadcrumbs={breadcrumbs}
      notice={notice}
      plainFacts
      leadFacts={[t("migrations.status"), t("migrations.summary")]}
      facts={facts}
      overlays={overlays}
      actions={(
        <>
          <Button label={t("migrations.detailsTitle")} variant="secondary" onClick={() => setDetailsOpen(true)} />
          <Button label={t("migrations.newImport")} variant="secondary" onClick={onStartNew} />
        </>
      )}
    >
      <OutcomePanel
        lead={unresolvedCount > 0
          ? t("migrations.openUnresolved", { count: unresolvedCount, number: formatInlineCount(unresolvedCount) })
          : migratedSentence}
        rest={unresolvedCount > 0 ? migratedSentence : t("migrations.openNone")}
      >
        <SegmentedBar
          isLead
          tone="solid"
          total={migratedCount + unresolvedCount}
          segments={[
            { label: t("migrations.barMigrated"), count: migratedCount, variant: "success" },
            ...UNRESOLVED_GROUPS.map((group) => ({ label: t(group.label), count: summary.counts[group.key], variant: group.variant })),
          ]}
        />
      </OutcomePanel>
      {/* What still needs a look comes first; with nothing unresolved, the migrated records do. */}
      {unresolvedCount > 0 ? <>{unresolved}{migrated}</> : <>{migrated}{unresolved}</>}
    </Page>
  );
}
