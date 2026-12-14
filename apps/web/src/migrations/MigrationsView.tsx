import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMemo, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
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
import { Person, personName, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import {
  formatObservationPeriod,
  importDisplayTitle,
  MIGRATIONS_DESCRIPTION,
  preservedSummary,
  sourcePlatformLabels,
  totalUnresolved,
} from "./labels";
import MigrationRehearsal from "./MigrationRehearsal";
import MigrationReportView from "./MigrationReportView";
import { migrationHref, migrationsSearch, parseMigrationsRoute } from "./route";
import type { MigrationImportSummary } from "./transport";
import { useMigrationList } from "./useMigrations";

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
  const wide = !useIsCompact();

  const narrowColumns: TableColumn<MigrationImportSummary>[] = [
    {
      key: "import",
      header: "Import",
      width: proportional(1),
      renderCell: (item) => {
        const unresolved = totalUnresolved(item.counts);
        return (
          <ItemLines>
            <Link
              href={migrationHref({ kind: "report", importId: item.id })}
              hasUnderline
              onClick={(event) => {
                event.preventDefault();
                onOpen(item.id);
              }}
            >
              {importDisplayTitle(item)}
            </Link>
            <InlineFacts
              items={[
                sourcePlatformLabels[item.sourcePlatform],
                <bdi key="importer">{item.importedBy ? personName(item.importedBy) : UNKNOWN_MEMBER_LABEL}</bdi>,
                <DateText key="date" value={item.importedAt} withTime />,
              ]}
            />
            <LifecycleText
              kind="migration"
              state={item.status}
              detail={`${preservedSummary(item.counts)} · ${unresolved} unresolved`}
            />
          </ItemLines>
        );
      },
    },
  ];

  const columns: TableColumn<MigrationImportSummary>[] = [
    {
      key: "import",
      header: "Import",
      width: proportional(3),
      renderCell: (item) => (
        <ItemLines>
          <Link
            href={migrationHref({ kind: "report", importId: item.id })}
            hasUnderline
            onClick={(event) => {
              event.preventDefault();
              onOpen(item.id);
            }}
          >
            {importDisplayTitle(item)}
          </Link>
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
      header: "Results",
      width: wide ? proportional(3) : proportional(2),
      renderCell: (item) => {
        const unresolved = totalUnresolved(item.counts);
        return (
          <TightStack>
            <Text>{preservedSummary(item.counts)}</Text>
            <Text type="supporting" color="secondary">
              {unresolved === 1 ? "1 unresolved item" : `${unresolved} unresolved items`}
            </Text>
          </TightStack>
        );
      },
    },
    ...(wide ? [{
      key: "period",
      header: "Observation period",
      width: pixel(176),
      renderCell: (item: MigrationImportSummary) => <Text>{formatObservationPeriod(item.observationPeriod)}</Text>,
    }] : []),
    {
      key: "importedBy",
      header: "Imported by",
      width: wide ? proportional(3) : pixel(260),
      renderCell: (item) => <Person person={item.importedBy} secondary={<DateText value={item.importedAt} withTime />} inline />,
    },
    {
      key: "status",
      header: "Status",
      width: pixel(112),
      renderCell: (item) => <LifecycleText kind="migration" state={item.status} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label="Past imports"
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
      <Page type="settings" title="Import" description={MIGRATIONS_DESCRIPTION}>
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Import unavailable"
          description="Could not confirm program management access for this workspace."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  if (!list.imports && list.status === "loading") {
    return (
      <Page type="settings" title="Import" description={MIGRATIONS_DESCRIPTION}>
        <RegionSkeleton label="Loading imports" rows={5} />
      </Page>
    );
  }

  if (!list.imports) {
    return (
      <Page type="settings" title="Import" description={MIGRATIONS_DESCRIPTION}>
        <PageFailure
          kind="load"
          title="Could not load imports"
          description="Try loading the workspace import history again."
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
      title="Could not refresh imports. Showing the last loaded list."
      onRetry={list.retry}
    />
  ) : undefined;

  const isPaged = list.page > 1 || list.hasMore;
  const pagination = isPaged ? (
    <Pagination
      variant="none"
      label="Import pages"
      page={list.page}
      hasMore={list.hasMore}
      isDisabled={!list.settled}
      onChange={list.goTo}
    />
  ) : undefined;

  return (
    <Page
      type="settings"
      title="Import"
      description={MIGRATIONS_DESCRIPTION}
      primaryAction={<Button label="New import" variant="primary" onClick={openNew} />}
      notice={notice}
    >
      {storageNotSetUp && (
        <ContentStack as="section" aria-label="Document storage">
          <ServerCapabilityNotSetUp
            capability="document-storage"
            consequence="Private document storage is not set up on this server, so evidence files from an export cannot be stored yet. You can still preview exports and import controls and policies."
            access={access}
            headingLevel={2}
          />
        </ContentStack>
      )}

      {count > 0 || list.page > 1 ? (
        <Region
          title="Past imports"
          meta={`${count === 1 ? "1 import" : `${count} imports`}${isPaged ? " shown" : ""} · newest first`}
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
                title="No imports on this page"
                description="Return to the previous page to see past imports."
              />
              {pagination}
            </>
          )}
          {list.pagingError && (
            <PageFailure
              kind="load"
              title="Could not load older imports."
              onRetry={list.retry}
            />
          )}
        </Region>
      ) : !storageNotSetUp ? (
        <Region title="Past imports">
          <EmptyState
            headingLevel={3}
            title="No imports yet"
            description="Past imports and their reports appear here."
          />
        </Region>
      ) : null}
    </Page>
  );
}
