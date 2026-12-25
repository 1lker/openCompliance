import { formatInlineCount } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMemo, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  InlineFacts,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { ServerCapabilityNotSetUp } from "../server-setup/ServerCapabilityNotSetUp";
import { Person, personName } from "../ui/Person";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import {
  formatObservationPeriod,
  importDisplayTitle,
  preservedSummary,
  sourcePlatformLabels,
} from "./display";
import { totalUnresolved } from "./labels";
import MigrationRehearsal from "./MigrationRehearsal";
import MigrationReportView from "./MigrationReportView";
import { migrationHref, migrationsSearch, parseMigrationsRoute } from "./route";
import type { MigrationImportSummary } from "./transport";
import { useMigrationList } from "./useMigrations";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { TextLink } from "../ui/layout/TextLink";

function ImportHistoryTable({
  imports,
  isBusy,
  pagination,
  onOpen,
}: {
  imports: readonly MigrationImportSummary[];
  isBusy?: boolean;
  pagination?: ReactNode;
  onOpen: (importId: string) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const wide = !useIsCompact();

  const narrowColumns: TableColumn<MigrationImportSummary>[] = [
    {
      key: "import",
      header: t("migrations.import"),
      width: proportional(1),
      renderCell: (item) => {
        const unresolved = totalUnresolved(item.counts);
        return (
          <ItemLines>
            <TextLink
              href={migrationHref({ kind: "report", importId: item.id })}
              onClick={(event) => {
                event.preventDefault();
                onOpen(item.id);
              }}
            >
              {importDisplayTitle(item)}
            </TextLink>
            <InlineFacts
              items={[
                sourcePlatformLabels[item.sourcePlatform],
                <bdi key="importer">{item.importedBy ? personName(item.importedBy) : t("migrations.unknown")}</bdi>,
                <DateText key="date" value={item.importedAt} withTime />,
              ]}
            />
            <LifecycleText
              kind="migration"
              state={item.status}
              detail={t("migrations.compact", { summary: preservedSummary(item.counts), number: formatInlineCount(unresolved) })}
            />
          </ItemLines>
        );
      },
    },
  ];

  const columns: TableColumn<MigrationImportSummary>[] = [
    {
      key: "import",
      header: t("migrations.import"),
      width: proportional(3),
      renderCell: (item) => (
        <ItemLines>
          <TextLink
            href={migrationHref({ kind: "report", importId: item.id })}
            onClick={(event) => {
              event.preventDefault();
              onOpen(item.id);
            }}
          >
            {importDisplayTitle(item)}
          </TextLink>
          <InlineFacts
            items={[
              sourcePlatformLabels[item.sourcePlatform],
              item.sourceWorkspaceName || false,
              <MachineText key="digest" type="supporting" color="secondary">{truncateMiddle(item.archiveDigest)}</MachineText>,
            ]}
          />
        </ItemLines>
      ),
    },
    {
      key: "summary",
      header: t("migrations.results"),
      width: wide ? proportional(3) : proportional(2),
      renderCell: (item) => {
        const unresolved = totalUnresolved(item.counts);
        return (
          <TightStack>
            <Text>{preservedSummary(item.counts)}</Text>
            <Text type="supporting" color="secondary">
              {t("migrations.unresolvedCount", { count: unresolved, number: formatInlineCount(unresolved) })}
            </Text>
          </TightStack>
        );
      },
    },
    ...(wide ? [{
      key: "period",
      header: t("migrations.period"),
      width: pixel(176),
      renderCell: (item: MigrationImportSummary) => <Text>{formatObservationPeriod(item.observationPeriod)}</Text>,
    }] : []),
    {
      key: "importedBy",
      header: t("migrations.importedBy"),
      width: wide ? proportional(3) : pixel(260),
      renderCell: (item) => <Person person={item.importedBy} secondary={<DateText value={item.importedAt} withTime />} inline />,
    },
    {
      key: "status",
      header: t("migrations.status"),
      width: pixel(112),
      renderCell: (item) => <LifecycleText kind="migration" state={item.status} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={t("migrations.past")}
      aria-busy={isBusy || undefined}
      data={imports}
      idKey="id"
      verticalAlign="middle"
      columns={columns}
      narrowColumns={narrowColumns}
      pagination={pagination}
    />
  );
}

/**
 * DESIGN.md pattern 1 (register list and record detail) for past imports and persisted reports,
 * paired with pattern 3 (multi-step setup) for upload, dry-run preview, and confirmation.
 */
export default function MigrationsView({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const route = useMemo(() => parseMigrationsRoute(search), [search]);
  const list = useMigrationList(access, onAccessChange);

  const openList = () => onNavigateSearch(migrationsSearch({ kind: "list" }));
  const openNew = () => onNavigateSearch(migrationsSearch({ kind: "new" }));
  const openReport = (importId: string) => onNavigateSearch(migrationsSearch({ kind: "report", importId }));

  if (route.kind === "new") {
    return (
      <MigrationRehearsal
        access={access}
        settings={list.settings}
        onCancel={openList}
        onCompleted={(report) => openReport(report.import.id)}
        onAccessChange={onAccessChange}
      />
    );
  }

  if (route.kind === "report") {
    return (
      <MigrationReportView
        access={access}
        importId={route.importId}
        onStartNew={openNew}
        onAccessChange={onAccessChange}
      />
    );
  }

  if (route.kind === "invalid-report") {
    return (
      <MigrationReportView
        access={access}
        importId={null}
        onStartNew={openNew}
        onAccessChange={onAccessChange}
      />
    );
  }

  if (list.status === "unavailable") {
    return (
      <Page type="settings" title={t("migrations.import")}>
        <PageUnavailable />
      </Page>
    );
  }

  if (!list.imports && list.status === "loading") {
    return (
      <Page type="settings" title={t("migrations.import")}>
        <RegionSkeleton label={t("migrations.loading")} rows={5} />
      </Page>
    );
  }

  if (!list.imports) {
    return (
      <Page type="settings" title={t("migrations.import")}>
        <PageFailure
          kind="load"
          title={t("migrations.listFailed")}
          description={t("migrations.retryList")}
          onRetry={list.retry}
        />
      </Page>
    );
  }

  const imports = list.imports;
  const count = imports.length;
  const storageNotSetUp = list.settings !== undefined && !list.settings.documentStorageAvailable;
  const notice = list.status === "error" && !list.pagingError ? (
    <PageFailure
      kind="refresh"
      title={t("migrations.refreshFailed")}
      onRetry={list.retry}
    />
  ) : undefined;

  const isPaged = list.page > 1 || list.hasMore;
  const pagination = isPaged ? (
    <Pager
      label={t("migrations.pages")}
      page={list.page}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={count}
      hasMore={list.hasMore}
      isDisabled={!list.settled}
      onChange={list.goTo}
    />
  ) : undefined;

  return (
    <Page
      type="settings"
      title={t("migrations.import")}
      primaryAction={<Button data-create-action="true" label={t("migrations.newImport")} variant="primary" icon={<Icon icon="oc:add" />} onClick={openNew} />}
      notice={notice}
    >
      {storageNotSetUp && (
        <ContentStack as="section" aria-label={t("migrations.storage")}>
          <ServerCapabilityNotSetUp
            capability="document-storage"
            consequence={t("migrations.unavailableStorage")}
            access={access}
            headingLevel={2}
          />
        </ContentStack>
      )}

      {count > 0 || list.page > 1 ? (
        <Region
          title={t("migrations.past")}
          meta={isPaged ? t("migrations.importsShown", { count, number: formatInlineCount(count) }) : formatInlineCount(count)}
        >
          {count > 0 ? (
            <ImportHistoryTable
              imports={imports}
              isBusy={list.busy}
              pagination={pagination}
              onOpen={openReport}
            />
          ) : (
            <>
              <EmptyState
                isCompact
                headingLevel={3}
                title={t("migrations.emptyPage")}
                description={t("migrations.previousPage")}
              />
              {pagination}
            </>
          )}
          {list.pagingError && (
            <PageFailure
              kind="load"
              title={t("migrations.olderFailed")}
              onRetry={list.retry}
            />
          )}
        </Region>
      ) : !storageNotSetUp ? (
        <Region title={t("migrations.past")}>
          <EmptyState
            headingLevel={3}
            title={t("migrations.empty")}
            description={t("migrations.emptyHint")}
          />
        </Region>
      ) : null}
    </Page>
  );
}
