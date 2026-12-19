import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { grantLabel, grantPurpose } from "./grants";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { queryOptions, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { ConnectionSetOnServerError, removeConnection } from "../connectors/connectorSettings";
import { providerDisplay } from "../connectors/providerDisplay";
import { resolveRunUnsetSettings } from "../connectors/runCoverage";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { connectionCause, connectionState } from "../connectors/connectionState";
import { connectionInventoryQuery } from "../connectors/queries";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { isRoleRestricted } from "../workspace-session/selectors";
import { isInventoryProvider, setConnected, type ConnectorProvider } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { ApiError, isAuthError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import { readCatalog, type CoverageReason, type TestCatalogEntry, type TestScopeState } from "../test-catalog/transport";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  InlineFacts,
  InlineRow,
  MachineText,
  Page,
  type PageProps,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
  TightStack,
} from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { coverageBesideResult, CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import ConnectorScreenNotice, { hasPressingNotice, missingSettingsNamedFor, sourceGapNamed, type DataFailure } from "./ConnectorScreenNotice";
import { RunNoticeContext } from "./runNotice";
import {
  connectorQueryKeys,
  loadConnection,
  saveSchedule as postSchedule,
  startRun as postRun,
  type AccessGrant,
  type BaseConnection,
  type ConnectorScreenDefinition,
} from "./definition";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";

type ScheduleChange = { intervalHours: number; enabled: boolean };
type CatalogLoadState = "loading" | "error" | "ready";

type TestRow = {
  ruleId: string;
  title: string;
  summary: string | null;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
};

const COVERAGE_KINDS: Record<"complete" | "partial" | "unknown", Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, targetId: string | null, exact: boolean): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const matching = targetId ? entry.scopes.filter((scope) => scope.targetId === targetId) : entry.scopes;
  // Where the target is the recorded one, another target's result is never this connection's.
  const scopes = matching.length > 0 || (exact && targetId) ? matching : entry.scopes;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

/** Each test's newest answer: the latest run's when it is the newest, otherwise the catalogue's last recorded check. */
function buildTestRows<C extends BaseConnection>(
  definition: ConnectorScreenDefinition<C>,
  connection: C,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): TestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const run = connection.latestRun as NonNullable<C["latestRun"]> | null;
  const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

  const toRow = (ruleId: string, title: string): TestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, definition.targetId(connection), definition.exactTarget ?? false);
    const fromRun = run && !run.failure ? definition.runResult(run, ruleId) : null;

    if (run && fromRun && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      const scopeMatchesRun = scope !== undefined
        && ((fromRun.checkId !== "" && scope.checkId === fromRun.checkId)
          || (Number.isFinite(runFinishedAt) && timestampMs(scope.checkedAt) === runFinishedAt));
      return {
        ruleId,
        title,
        summary: fromRun.summary,
        status: "ready",
        result: fromRun.outcome,
        coverage: COVERAGE_KINDS[fromRun.coverage],
        coverageReasons: fromRun.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          fromRun.coverageReasons,
          scope,
          scopeMatchesRun,
          fromRun.missingParameters,
          (name) => definition.parameterNames[name] ?? name,
        ),
        checkedAt: run.finishedAt,
        checkId: fromRun.checkId || null,
      };
    }
    if (scope) {
      return {
        ruleId,
        title,
        summary: null,
        status: "ready",
        result: scope.result,
        coverage: COVERAGE_KINDS[scope.coverage],
        coverageReasons: scope.coverageReasons,
        unsetSettings: scope.unsetSettings,
        checkedAt: scope.checkedAt,
        checkId: scope.checkId,
      };
    }
    const blank = { ruleId, title, summary: null, coverage: null, coverageReasons: [], checkedAt: null, checkId: null };
    if (catalogState !== "ready") {
      return { ...blank, status: catalogState === "loading" ? "loading" : "unavailable", result: null };
    }
    return { ...blank, status: "ready", result: "not_run" };
  };

  const seen = new Set<string>();
  const rows: TestRow[] = [];
  for (const known of definition.tests) {
    seen.add(known.ruleId);
    const title = byId.get(known.ruleId)?.title;
    // Keep custom or newer catalogue titles verbatim.
    rows.push(toRow(known.ruleId, title != null && title !== translate(known.titleKey, { lng: "en" })
      ? title : translate(known.titleKey)));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === definition.provider && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

/** Reasons a source gap explains; the page's notice says that gap in the server's own words. */
const SOURCE_GAP_REASONS: ReadonlySet<CoverageReason> = new Set<CoverageReason>([
  "missing_permission", "pagination_gap", "rate_limit", "source_unavailable", "out_of_licence",
]);

/**
 * Why a row's run could not read everything, as one muted line under its title. A setting that is not set, or a source
 * gap, is left out when the page's notice already names it (say it once).
 */
function rowReason(row: TestRow, settingsNamed: boolean, sourceNamed: boolean): string | null {
  const reasons = row.coverageReasons.filter((reason) => !(settingsNamed && reason === "setting_not_set")
    && !(sourceNamed && SOURCE_GAP_REASONS.has(reason)));
  return reasons.length > 0 ? reasonText(reasons, row.unsetSettings) : null;
}

function TestsTable({ label, rows, settingsNamedFor, sourceNamed }: {
  label: string;
  rows: readonly TestRow[];
  /** The tests whose unset settings the page's notice names. */
  settingsNamedFor: ReadonlySet<string>;
  /** The page's notice explains why the source could not be read. */
  sourceNamed: boolean;
}) {
  const { t } = useTranslation("workspace-admin");
  const resultCell = (row: TestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable" || row.result === null) return <Text color="secondary">{t("connections.unavailable")}</Text>;
    return (
      <InlineRow>
        <CheckResultBadge result={row.result} />
        {coverageBesideResult(row.result, row.coverage) && <CoverageText coverage={row.coverage} />}
      </InlineRow>
    );
  };

  // A run in progress is said once, beside the Tests heading.
  const checkedTime = (row: TestRow) => (
    row.status === "ready" && row.checkedAt ? <DateText value={row.checkedAt} withTime /> : null
  );

  // The date opens the check it recorded, so the row stays one line (Linear: the row is the way in).
  const checkedCell = (row: TestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable") return <Text color="secondary">{t("connections.unavailable")}</Text>;
    if (row.checkedAt && row.checkId) {
      return (
        <TextLink href={evidenceHref(row.checkId)}>
          <DateText value={row.checkedAt} withTime />
          <VisuallyHidden>{` · ${t("connections.openCheck")}`}</VisuallyHidden>
        </TextLink>
      );
    }
    return checkedTime(row) ?? <Text color="secondary">{t("connections.notRun")}</Text>;
  };

  const subline = (row: TestRow) => {
    const reason = row.status === "ready" ? rowReason(row, settingsNamedFor.has(row.ruleId), sourceNamed) : null;
    return [row.summary, reason].filter((item): item is string => Boolean(item));
  };

  const narrowColumns: TableColumn<TestRow>[] = [{
    key: "test",
    header: t("connections.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {(subline(row).length > 0 || time) && <InlineFacts items={[...subline(row), time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("connections.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: t("connections.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => {
        const facts = subline(row);
        return (
          <TightStack>
            <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
            {facts.length > 0 && <InlineFacts items={facts} />}
          </TightStack>
        );
      },
    },
    { key: "result", header: t("connections.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("connections.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("connections.testList", { label })}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

const GRANT_SEPARATORS = /(?<=[:,])/;

/** A long scope name (`read:team,project`) may wrap after its separators instead of overflowing a phone. */
function Breakable({ value }: { value: string }) {
  return (
    <>
      {value.split(GRANT_SEPARATORS).map((part, index) => (
        <Fragment key={index}>
          {index > 0 && <wbr />}
          {part}
        </Fragment>
      ))}
    </>
  );
}

function AccessRegion({ label, grants, noun, description, pressing = false, read }: {
  label: string;
  /** A run finished, so a grant it could not confirm reads "Not checked" rather than "Not checked yet". */
  read: boolean;
  /** The description carries a caution the member must read, so it never folds away. */
  pressing?: boolean;
  grants: readonly AccessGrant[];
  noun: ConnectorScreenDefinition<BaseConnection>["access"]["noun"];
  description: string;
}) {
  const { t } = useTranslation("workspace-admin");
  const narrow = useIsNarrow();
  const rows = (
    <Rows aria-label={t(`connections.accessList.${noun}`, { label })}>
      {grants.map((item) => {
        const status = (
          <LifecycleText
            kind="connector_scope"
            state={item.granted === null ? (read ? "unread" : "unchecked") : item.granted ? "granted" : "missing"}
          />
        );
        return (
          <ListItem
            key={item.permission}
            align="first-line"
            label={<MachineText><Breakable value={grantLabel(item.permission)} /></MachineText>}
            description={(
              <TightStack>
                <Text color="secondary">{grantPurpose(item)}</Text>
                {narrow && status}
              </TightStack>
            )}
            endContent={narrow ? undefined : status}
          />
        );
      })}
    </Rows>
  );
  // Nothing to act on when every grant was confirmed: the list and its explanation fold behind one line.
  const allGranted = !pressing && grants.length > 0 && grants.every((item) => item.granted === true);
  return (
    <Region
      title={t("connections.access")}
      meta={t(`connections.accessCount.${noun}`, { count: grants.length, number: formatInlineCount(grants.length) })}
      description={allGranted ? undefined : description}
      isDescriptionShown={pressing}
    >
      {allGranted ? (
        <Collapsible
          defaultIsOpen={false}
          trigger={(
            <Text as="span" type="label" weight="semibold">
              {t(`connections.allGranted.${noun}`, { count: grants.length, number: formatInlineCount(grants.length) })}
            </Text>
          )}
        >
          <ContentStack>
            <Text as="p" color="secondary">{description}</Text>
            {rows}
          </ContentStack>
        </Collapsible>
      ) : rows}
    </Region>
  );
}

type ConnectionPage = Omit<PageProps, "type" | "mark"> & {
  provider: ConnectorProvider;
  denied?: boolean | "scope";
  failure?: Pick<React.ComponentProps<typeof PageFailure>, "title" | "description" | "onRetry">;
  setup?: Omit<React.ComponentProps<typeof ConnectorNotSetUp>, "provider" | "labelledBy">;
  health?: ConnectionHealthState;
  /** Why the connection is not healthy, shown beside its health in the title line. */
  healthReason?: ReactNode;
};

type DefinitionProps<C extends BaseConnection> = {
  access: WorkspaceAccess;
  definition: ConnectorScreenDefinition<C>;
};

/** Providers with their own run models supply their regions directly. Both paths use the same connection page. */
export default function ConnectorScreen<C extends BaseConnection>(props: DefinitionProps<C> | ConnectionPage) {
  if ("definition" in props) return <DefinedConnection {...props} />;
  return <ConnectionContent {...props} />;
}

/** Inventory supplies the same reason as the list, including incomplete runs on a working connection. */
function ConnectionStatus({ provider, health }: { provider: ConnectorProvider; health: ConnectionHealthState }) {
  const { access } = useWorkspaceRoute();
  if (!access || access.workspaceId === "demo" || isRoleRestricted(access, "connectors")
    || !isInventoryProvider(provider) || health === "not_configured" || health === "configured") {
    return <ConnectorHealthText state={health} cause={connectionCause(health)} />;
  }
  return <InventoryStatus access={access} provider={provider} health={health} />;
}

function InventoryStatus({ access, provider, health }: {
  access: WorkspaceAccess;
  provider: ConnectorProvider;
  health: ConnectionHealthState;
}) {
  const inventory = useQuery(connectionInventoryQuery(access));
  const connector = inventory.data?.connectors.find((item) => item.provider === provider);
  const status = connector && connectionState(connector);
  if (status?.cause) return <ConnectorHealthText state={status.state} cause={status.cause} />;
  if (status?.state === "verified" && health === "verified") {
    return <ConnectorHealthText state={health} reason={status.detail} />;
  }
  return <ConnectorHealthText state={health} cause={connectionCause(health)} />;
}

function ConnectionContent({ provider, health, healthReason, status, denied, failure, setup, ...page }: ConnectionPage) {
  const id = useId();
  const headingId = page.headingId ?? id;
  const mark = useMemo(() => ({ kind: "connector", id: provider }) as const, [provider]);
  if (denied || failure || setup) {
    return (
      <Page
        type="connection"
        mark={mark}
        title={page.title}
        actions={null}
        headingId={setup ? headingId : page.headingId}
        notice={page.notice}
      >
        {denied && <PageUnavailable reason={denied === "scope" ? "scope" : "role"} />}
        {failure && <PageFailure kind="load" headingLevel={2} {...failure} />}
        {setup && <ConnectorNotSetUp {...setup} provider={provider} labelledBy={headingId} />}
        {page.children}
      </Page>
    );
  }
  return (
    <Page
      {...page}
      type="connection"
      mark={mark}
      status={health === undefined ? status : healthReason
        ? <ConnectorHealthText state={health} reason={healthReason} />
        : <ConnectionStatus provider={provider} health={health} />}
    />
  );
}

/**
 * The connection page of a connector that reads one account on a schedule (DESIGN.md "Record page template",
 * connection type): its health in the title line, the account and schedule in the Properties panel, then its tests,
 * what the latest run read, and the access its credential needs. Run now, the schedule and Disconnect are the
 * header's actions. Each connector supplies only what differs, as a `ConnectorScreenDefinition`.
 */
function DefinedConnection<C extends BaseConnection>({ access, definition }: DefinitionProps<C>) {
  const { t } = useTranslation("workspace-admin");
  const { provider, view, path } = definition;
  const label = providerDisplay[provider].label;
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectFailed, setDisconnectFailed] = useState(false);
  const [confirmingRemove, setConfirmingRemove] = useState(false);
  const [removeFailure, setRemoveFailure] = useState("");

  const queryClient = useQueryClient();
  const keys = useMemo(() => connectorQueryKeys(view, access), [view, access]);
  // Read again while a run holds the lease, so its result appears when it ends.
  const query = useQuery(queryOptions({
    queryKey: keys.connection,
    queryFn: ({ signal }) => loadConnection<C>(access, path, label, signal, definition.isValid),
    refetchInterval: (current) => (current.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  }));
  const connection = query.data;
  const failed = query.isError && !query.isFetching && !connection;
  const configured = connection?.configured ?? false;
  const credentials = useCredentialChange(access, provider, configured && !connection?.disconnected);
  const testsQuery = useQuery(queryOptions({
    queryKey: keys.tests,
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled: configured,
    retry: false,
  }));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";

  const { isError: connectionErrored, refetch: refetchConnection } = query;
  const { isError: testsErrored, refetch: refetchTests } = testsQuery;
  const retryFailed = useCallback(() => {
    if (connectionErrored) void refetchConnection();
    if (testsErrored) void refetchTests();
  }, [connectionErrored, refetchConnection, testsErrored, refetchTests]);

  const refreshResults = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: keys.tests, exact: true });
    void queryClient.invalidateQueries({ queryKey: connectionInventoryQuery(access).queryKey, exact: true });
  }, [access, keys, queryClient]);
  const wasRunning = useRef(false);
  const isRunning = configured && (connection?.running ?? false);
  useEffect(() => {
    if (wasRunning.current && !isRunning) refreshResults();
    wasRunning.current = isRunning;
  }, [isRunning, refreshResults]);

  const setConnection = useCallback((next: C) => {
    queryClient.setQueryData(keys.connection, next);
    refreshResults();
  }, [keys, queryClient, refreshResults]);
  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: keys.connection, exact: true });
    refreshResults();
  }, [keys, queryClient, refreshResults]);

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => postRun<C>(access, path, label, definition.isValid),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => postSchedule<C>(access, path, label, intervalHours, enabled, definition.isValid),
    onSuccess: setConnection,
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, provider, connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done(t("connections.started")),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          if (error.code?.endsWith("run_in_progress")) toast.failed(t("connections.running"));
          else if (error.code === "connector_disconnected") toast.failed(t("connections.disconnected", { label }));
          else if (error.code === "collection_paused") {
            toast.failed(t("connections.paused"));
          } else toast.failed(t("connections.startFailed", { label }));
          refresh();
          return;
        }
        if (error instanceof ApiError && error.status === 404) {
          toast.failed(t("connections.notConnected", { label }));
          refresh();
          return;
        }
        toast.failed(t("connections.startFailed", { label }), { retry: runNow });
      },
    });
  }, [startRun, refresh, toast, label, t]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const changeSchedule = useCallback((change: ScheduleChange, fromDialog: boolean) => {
    setScheduleError("");
    saveSchedule(change, {
      onSuccess: () => {
        setEditingSchedule(false);
        toast.done(change.enabled ? t("connections.saved") : t("connections.disabled"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = error instanceof ApiError && error.code === "connector_disconnected"
          ? "connections.disconnectedMessage"
          : error instanceof ApiError && error.code === "invalid_schedule_interval"
            ? "connections.interval"
            : error instanceof ApiError && error.status === 404
              ? "connections.notConnected"
              : "connections.failed";
        if (fromDialog) setScheduleError(message);
        else toast.failed(t(message, { label }));
        refresh();
      },
    });
  }, [saveSchedule, toast, refresh, label, t]);

  // The wait for the server to load its connectors again stops when the page goes away.
  const removing = useRef<AbortController | null>(null);
  useEffect(() => () => removing.current?.abort(), []);
  const { mutate: mutateRemove, isPending: removingConnection } = useMutation({
    mutationFn: () => {
      removing.current = new AbortController();
      return removeConnection(access, provider, query.data?.disconnected === true, removing.current.signal);
    },
    onSuccess: () => {
      setConfirmingRemove(false);
      toast.done(t("connections.removed", { label }));
      void queryClient.invalidateQueries();
    },
    onError: (error) => {
      if (isAuthError(error)) return;
      setRemoveFailure(error instanceof ConnectionSetOnServerError ? "connections.removeServerSet" : "connections.removeFailed");
    },
  });

  const confirmDisconnect = useCallback(() => {
    setDisconnectFailed(false);
    mutateConnection(false, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done(t("connections.disconnectedMessage", { label }));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectFailed(true);
      },
    });
  }, [mutateConnection, toast, label, t]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("connections.reconnected", { label })),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(t("connections.reconnectFailed", { label }));
      },
    });
  }, [mutateConnection, toast, label, t]);

  const testRows = connection?.configured
    ? buildTestRows(definition, connection, testsQuery.data?.entries, catalogState)
    : [];

  if (!connection) {
    if (!failed || (query.error instanceof ApiError && query.error.status === 401)) return <WorkspacePending view={view} />;
    if (query.error instanceof ApiError && query.error.status === 403) return <ConnectorScreen provider={provider} denied />;
    return (
      <ConnectorScreen
        provider={provider}
        failure={{ title: t("connections.connectionFailed", { label }), description: t("connections.loadFailed"), onRetry: refresh }}
      />
    );
  }

  const grants = definition.access.grants(connection);
  if (!connection.configured) {
    return (
      <ConnectorScreen
        provider={provider}
        setup={{
          access,
          consequence: definition.consequence,
          permissions: grants.length > 0 && (
            <AccessRegion
              label={label}
              grants={grants}
              noun={definition.access.noun}
              description={definition.access.setupDescription}
              read={false}
            />
          ),
        }}
      />
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const run = connection.latestRun as NonNullable<C["latestRun"]> | null;

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button label={t("connections.enable")} variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
      )}
      <Button
        label={run ? t("connections.runAgain") : t("connections.runNow")}
        variant="secondary"
        isLoading={starting || running}
        isDisabled={starting || running || disconnected}
        onClick={runNow}
      />
      <PageHeaderMenu
        label={t("connections.actions", { label })}
        items={[
          ...(scheduleOn ? [
            { label: t("connections.edit"), isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: t("connections.disable"),
              isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          ...credentials.items,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: t("connections.reconnect"), isDisabled: togglingConnection, onClick: reconnect }]
            : [{
              label: t("connections.disconnect"),
              variant: "destructive" as const,
              isDisabled: togglingConnection,
              onClick: () => {
                setDisconnectFailed(false);
                setConfirmingDisconnect(true);
              },
            }]),
          {
            label: t("connections.remove"),
            variant: "destructive" as const,
            isDisabled: togglingConnection || removingConnection,
            onClick: () => {
              setRemoveFailure("");
              setConfirmingRemove(true);
            },
          },
        ]}
      />
    </>
  );

  const connectionRefetchFailed = query.isRefetchError;
  const testsRefetchFailed = testsQuery.isRefetchError;
  const testsLoadFailed = catalogState === "error";
  const dataFailure: DataFailure | null = connectionRefetchFailed || testsRefetchFailed || testsLoadFailed
    ? {
      connectionRefetchFailed,
      connectionLoadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      testsLoadFailed,
      testsRefetchFailed,
      testsLoadedAt: testsQuery.dataUpdatedAt > 0 ? new Date(testsQuery.dataUpdatedAt).toISOString() : null,
      retry: retryFailed,
    }
    : null;

  const facts = (
    <ContentStack as="section" aria-label={t("connections.connection")}>
      <Facts placement="page">
        {definition.accountFacts(connection).map((fact) => (
          <MetadataListItem key={fact.label} label={fact.label}>{fact.value}</MetadataListItem>
        ))}
        <MetadataListItem label={t("connections.schedule")}>{scheduleOn ? intervalText(intervalHours) : t("connections.off")}</MetadataListItem>
        <MetadataListItem label={t("connections.latest")}>
          {run ? <DateText value={run.finishedAt} withTime /> : t("connections.noRun")}
        </MetadataListItem>
        <MetadataListItem label={t("connections.next")}>
          {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
            : disconnected ? t("connections.stopped") : t("connections.unscheduled")}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {credentials.isOpen && <ConnectorConnect provider={provider} access={access} onReplacementClose={credentials.close} />}
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError && t(scheduleError, { label })}
          subtitle={t("connections.scheduleHint", { label })}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>
      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          cancelLabel={t("cancel")}
          onClose={() => setConfirmingDisconnect(false)}
          title={t("connections.confirmDisconnect", { label })}
          description={t("connections.disconnectHint")}
          actionLabel={t("connections.disconnect")}
          isBusy={togglingConnection}
          error={disconnectFailed ? t("connections.disconnectFailed", { label }) : undefined}
          onConfirm={confirmDisconnect}
        />
      </OverlayPresence>
      <OverlayPresence value={confirmingRemove}>
        <ConfirmDialog
          cancelLabel={t("cancel")}
          onClose={() => setConfirmingRemove(false)}
          title={t("connections.confirmRemove", { label })}
          description={t("connections.removeHint")}
          actionLabel={t("connections.remove")}
          actionVariant="destructive"
          isBusy={removingConnection}
          error={removeFailure ? t(removeFailure, { label }) : undefined}
          onConfirm={() => { setRemoveFailure(""); mutateRemove(); }}
        />
      </OverlayPresence>
    </>
  );

  const { Details } = definition;
  const settingsNamedFor = missingSettingsNamedFor(definition, connection, dataFailure);
  const sourceNamed = sourceGapNamed(definition, connection, dataFailure);
  const advisory = definition.advisory?.(connection) ?? null;
  const displacedAdvisory = advisory && typeof advisory.description === "string"
    && hasPressingNotice(definition, connection, dataFailure) ? advisory.description : null;
  return (
    <ConnectorScreen
      provider={provider}
      health={disconnected ? "not_configured" : connection.health}
      actions={headerActions}
      notice={<ConnectorScreenNotice definition={definition} connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("connections.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : definition.testsMeta?.(testRows.length)}
      >
        <TestsTable label={label} rows={testRows} settingsNamedFor={settingsNamedFor} sourceNamed={sourceNamed} />
      </Region>
      {Details && (
        <RunNoticeContext.Provider value={{ running, sourceNamed }}>
          <Details connection={connection} run={run && !run.failure ? run : null} settingsNamedFor={settingsNamedFor} />
        </RunNoticeContext.Provider>
      )}
      {grants.length > 0 && (
        <AccessRegion
          label={label}
          grants={grants}
          noun={definition.access.noun}
          description={displacedAdvisory ?? definition.access.connectedDescription}
          pressing={displacedAdvisory !== null || definition.access.cautionInDescription === true}
          read={run !== null && !running}
        />
      )}
    </ConnectorScreen>
  );
}
