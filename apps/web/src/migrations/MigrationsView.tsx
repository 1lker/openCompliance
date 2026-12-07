import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMemo } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  InlineFacts,
  ItemLines,
  MachineText,
  Page,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { Person, personName, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import { WorkspacePending } from "../WorkspaceFeedback";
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
  onOpen,
}: {
  imports: readonly MigrationImportSummary[];
  onOpen: (importId: string) => void;
}) {
  const wide = !useIsCompact();

  const narrowColumns: TableColumn<MigrationImportSummary>[] = [
    {
      key: "import",
      header: "Migration",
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
      header: "Migration",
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
      aria-label="Past migrations"
      data={imports}
      idKey="id"
      verticalAlign="middle"
      columns={columns}
      narrowColumns={narrowColumns}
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
      <Page type="settings" title="Migrations" description={MIGRATIONS_DESCRIPTION}>
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Migrations unavailable</Heading>}
          description="Could not confirm program management access for this workspace."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  if (!list.imports && list.status === "loading") {
    return (
      <Page type="settings" title="Migrations" description={MIGRATIONS_DESCRIPTION}>
        <WorkspacePending view="migrations" />
      </Page>
    );
  }

  if (!list.imports) {
    return (
      <Page type="settings" title="Migrations" description={MIGRATIONS_DESCRIPTION}>
        <Banner
          status="error"
          role="alert"
          title="Could not load migrations"
          description="Try loading the workspace migration history again."
          endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
        />
      </Page>
    );
  }

  const imports = list.imports;
  const count = imports.length;
  const storageNotSetUp = list.settings !== undefined && !list.settings.documentStorageAvailable;
  const notice = list.status === "error" && !list.pagingError ? (
    <Banner
      status="warning"
      role="status"
      title="Could not refresh migrations. Showing the last loaded list."
      endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
    />
  ) : undefined;

  return (
    <Page
      type="settings"
      title="Migrations"
      description={MIGRATIONS_DESCRIPTION}
      primaryAction={<Button label="New migration" variant="primary" onClick={openNew} />}
      notice={notice}
    >
      {storageNotSetUp && (
        <ContentStack as="section" aria-label="Document storage">
          <NotSetUp
            capability="Document storage"
            consequence="Private document storage is not set up on this server, so evidence files from an export cannot be stored yet. You can still rehearse exports and import controls and policies."
            access={access}
            headingLevel={2}
          />
        </ContentStack>
      )}

      {count > 0 ? (
        <Region
          title="Past migrations"
          meta={`${count === 1 ? "1 migration" : `${count} migrations`}${list.nextBefore ? " shown" : ""} · newest first`}
          actions={list.nextBefore && !list.pagingError ? (
            <Button
              label="Load older migrations"
              variant="secondary"
              isLoading={list.loadingMore}
              isDisabled={list.busy}
              onClick={list.loadMore}
            />
          ) : undefined}
        >
          <ImportHistoryTable imports={imports} onOpen={openReport} />
          {list.pagingError && (
            <Banner
              status="error"
              role="alert"
              title="Could not load older migrations."
              endContent={<Button label="Retry" variant="secondary" onClick={list.loadMore} />}
            />
          )}
        </Region>
      ) : !storageNotSetUp ? (
        <Region title="Past migrations">
          <EmptyState
            headingLevel={3}
            title="No migrations yet"
            description="Use New migration to upload a CISO Assistant backup or Drata snapshot, preview what survives, and confirm the import."
          />
        </Region>
      ) : null}
    </Page>
  );
}
