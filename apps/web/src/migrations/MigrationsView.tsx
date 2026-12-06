import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMemo } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeader } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Person, personName, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { Region } from "../ui/Region";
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
import { STACKED_QUERY, WIDE_QUERY } from "./MigrationTables";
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
  const stacked = useMediaQuery(STACKED_QUERY);
  const wide = useMediaQuery(WIDE_QUERY);

  const columns: TableColumn<MigrationImportSummary>[] = stacked ? [
    {
      key: "import",
      header: "Migration",
      width: proportional(1),
      renderCell: (item) => {
        const unresolved = totalUnresolved(item.counts);
        return (
          <VStack gap={1}>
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
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{sourcePlatformLabels[item.sourcePlatform]}</Fact>
              <Fact><bdi>{item.importedBy ? personName(item.importedBy) : UNKNOWN_MEMBER_LABEL}</bdi></Fact>
              <Fact><DateText value={item.importedAt} withTime /></Fact>
            </Text>
            <LifecycleText
              kind="migration"
              state={item.status}
              detail={`${preservedSummary(item.counts)} · ${unresolved} unresolved`}
            />
          </VStack>
        );
      },
    },
  ] : [
    {
      key: "import",
      header: "Migration",
      width: proportional(2),
      renderCell: (item) => (
        <VStack gap={0.5}>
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
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{sourcePlatformLabels[item.sourcePlatform]}</Fact>
            {item.sourceWorkspaceName && <Fact>{item.sourceWorkspaceName}</Fact>}
            <Fact><span className="oc-machine-text">{truncateMiddle(item.archiveDigest)}</span></Fact>
          </Text>
        </VStack>
      ),
    },
    {
      key: "summary",
      header: "Results",
      width: proportional(2),
      renderCell: (item) => {
        const unresolved = totalUnresolved(item.counts);
        return (
          <VStack gap={0.5}>
            <Text>{preservedSummary(item.counts)}</Text>
            <Text type="supporting" color="secondary">
              {unresolved === 1 ? "1 unresolved item" : `${unresolved} unresolved items`}
            </Text>
          </VStack>
        );
      },
    },
    ...(wide ? [{
      key: "period",
      header: "Observation period",
      width: pixel(180),
      renderCell: (item: MigrationImportSummary) => <Text>{formatObservationPeriod(item.observationPeriod)}</Text>,
    }] : []),
    {
      key: "importedBy",
      header: "Imported by",
      width: proportional(1),
      renderCell: (item) => <Person person={item.importedBy} secondary={<DateText value={item.importedAt} withTime />} inline />,
    },
    {
      key: "status",
      header: "Status",
      width: pixel(120),
      renderCell: (item) => <LifecycleText kind="migration" state={item.status} />,
    },
  ];

  return (
    <VStack className="oc-whole-times">
      <Table
        aria-label="Past migrations"
        data={[...imports]}
        idKey="id"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="middle"
        columns={columns}
      />
    </VStack>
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
      <VStack gap={5}>
        <PageHeader title="Migrations" description={MIGRATIONS_DESCRIPTION} />
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Migrations unavailable</Heading>}
          description="Could not confirm program management access for this workspace."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </VStack>
    );
  }

  if (!list.imports && list.status === "loading") {
    return (
      <VStack gap={5}>
        <PageHeader title="Migrations" description={MIGRATIONS_DESCRIPTION} />
        <WorkspacePending view="migrations" />
      </VStack>
    );
  }

  if (!list.imports) {
    return (
      <VStack gap={5}>
        <PageHeader title="Migrations" description={MIGRATIONS_DESCRIPTION} />
        <Banner
          status="error"
          role="alert"
          title="Could not load migrations"
          description="Try loading the workspace migration history again."
          endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
        />
      </VStack>
    );
  }

  const imports = list.imports;
  const count = imports.length;
  const storageNotSetUp = list.settings !== undefined && !list.settings.documentStorageAvailable;

  return (
    <VStack gap={5}>
      <PageHeader
        title="Migrations"
        description={MIGRATIONS_DESCRIPTION}
        primaryAction={<Button label="New migration" variant="primary" onClick={openNew} />}
      />

      {list.status === "error" && (
        <Banner
          status="warning"
          role="status"
          title="Could not refresh migrations. Showing the last loaded list."
          endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
        />
      )}

      {storageNotSetUp && (
        <VStack as="section" aria-label="Document storage">
          <Panel layout="padded">
            <NotSetUp
              capability="Document storage"
              consequence="Private document storage is not set up on this server, so evidence files from an archive cannot be stored yet. You can still rehearse archives and import controls and policies."
              access={access}
              headingLevel={2}
            />
          </Panel>
        </VStack>
      )}

      {count > 0 ? (
        <Region
          title="Past migrations"
          meta={`${count === 1 ? "1 migration" : `${count} migrations`}${list.nextBefore ? " shown" : ""} · newest first`}
        >
          <VStack gap={3}>
            <ImportHistoryTable imports={imports} onOpen={openReport} />
            {list.pagingError && (
              <Banner
                status="error"
                role="alert"
                title="Could not load older migrations."
                endContent={<Button label="Retry" variant="secondary" onClick={list.loadMore} />}
              />
            )}
            {list.nextBefore && !list.pagingError && (
              <HStack>
                <Button
                  label="Load older migrations"
                  variant="secondary"
                  isLoading={list.loadingMore}
                  isDisabled={list.busy}
                  onClick={list.loadMore}
                />
              </HStack>
            )}
          </VStack>
        </Region>
      ) : !storageNotSetUp ? (
        <Region title="Past migrations">
          <Panel layout="padded">
            <EmptyState
              headingLevel={3}
              title="No migrations yet"
              description="Use New migration to upload a CISO Assistant backup archive, preview what survives, and confirm the import."
            />
          </Panel>
        </Region>
      ) : null}
    </VStack>
  );
}
