import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { ControlApiError, isControlDate } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeaderMenu, PageHeaderStatus, usePageHeadingId } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { useActionToast } from "../ui/feedback";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { ripplingConnectionKeys, ripplingConnectionQuery, ripplingTestsQuery } from "./queries";
import {
  loadRipplingJoinersAndLeavers,
  runRipplingCheck,
  scheduleRipplingCheck,
  type HrPerson,
  type RipplingConnection as Connection,
  type RipplingDevice,
  type RipplingRun,
} from "./transport";

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };
type Period = { from: string; to: string };

const DEVICE_CHECK_RULE_ID = "rippling.device-disk-encryption";
const LEAVERS_END_DATE_RULE_ID = "rippling.leavers-have-end-date";
const GOOGLE_LEAVERS_RULE_ID = "google-workspace.leavers-suspended";

/** Every test that runs on Rippling or reads Rippling's people roster (IAN-431). */
const RIPPLING_TESTS = [
  {
    ruleId: DEVICE_CHECK_RULE_ID,
    title: "Disk encryption of computers managed through Rippling",
    relation: "Runs on Rippling",
  },
  {
    ruleId: LEAVERS_END_DATE_RULE_ID,
    title: "People who left have an end date recorded",
    relation: "Runs on Rippling",
  },
  {
    ruleId: GOOGLE_LEAVERS_RULE_ID,
    title: "Accounts of people who left are suspended",
    relation: "Reads Rippling's people roster",
  },
] as const;

type RipplingTestRow = {
  ruleId: string;
  title: string;
  relation: string;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  checkedAt: string | null;
  checkId: string | null;
};

type CatalogLoadState = "loading" | "error" | "ready";

type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

/** Why a run read nothing, in the words the setup guide uses. */
const FAILURES: Record<NonNullable<RipplingRun["failure"]>, { title: string; description: string }> = {
  token_unreadable: {
    title: "The API token could not be read",
    description: "Nothing was read. Check that OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE names a readable file that holds the token, then run again.",
  },
  token_refused: {
    title: "Rippling refused the API token",
    description: "Nothing was read. The token may have been revoked, or the admin who created it may have left: create a new token as the setup guide describes, then run again.",
  },
};

/** How much of the company the run read, as the shared coverage text words it. */
const COVERAGE_KINDS: Record<RipplingRun["assessment"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

/** Rippling's platform names as its device inventory shows them. */
const PLATFORM_NAMES: Record<string, string> = { MACOS: "macOS", WINDOWS: "Windows", IOS: "iOS", IPADOS: "iPadOS" };

/** The research names of the check's parameters, as the test Settings page titles them. */
const PARAMETER_NAMES: Record<string, string> = {
  inScopePlatforms: "Platforms in scope",
  maxDaysSinceMdmSync: "Sync window",
};

function platformName(platform: string | null): string {
  return platform ? PLATFORM_NAMES[platform] ?? platform : "Platform not reported";
}

function personName(person: HrPerson): string {
  return person.workEmail ?? person.id;
}

function dayOf(value: DateInputProps["value"]): string {
  return isControlDate(value) ? value : "";
}

function isRosterIncomplete(error: unknown): boolean {
  return error instanceof ControlApiError && error.code === "roster_incomplete";
}

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  return [...entry.scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): RipplingTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: RipplingTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string, relation: string): RipplingTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry);
    const run = ruleId === DEVICE_CHECK_RULE_ID ? connection.latestRun : null;
    if (run && (!scope || timestampMs(run.finishedAt) >= timestampMs(scope.checkedAt))) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        relation,
        status: "ready",
        result: run.outcome,
        coverage: COVERAGE_KINDS[run.assessment.coverage],
        coverageReasons: run.assessment.coverageReasons,
        checkedAt: run.finishedAt,
        checkId: run.checkId,
      };
    }
    if (scope) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        relation,
        status: "ready",
        result: scope.result,
        coverage: COVERAGE_KINDS[scope.coverage],
        coverageReasons: scope.coverageReasons,
        checkedAt: scope.checkedAt,
        checkId: scope.checkId,
      };
    }
    if (catalogState !== "ready") {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        relation,
        status: catalogState === "loading" ? "loading" : "unavailable",
        result: null,
        coverage: null,
        coverageReasons: [],
        checkedAt: null,
        checkId: null,
      };
    }
    return {
      ruleId,
      title: entry?.title ?? fallbackTitle,
      relation,
      status: "ready",
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      checkedAt: null,
      checkId: null,
    };
  };

  for (const known of RIPPLING_TESTS) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title, known.relation));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "rippling" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title, "Runs on Rippling"));
    }
  }
  return rows;
}

/**
 * The one notice the page shows, the most pressing first: a refresh that failed and left the
 * last result on screen, a disconnected connection, a run that read nothing, a scope Rippling
 * did not grant, a parameter that is not set, then a roster that was not read in full.
 */
function PageNotice({ connection, dataFailure }: {
  connection: Connection;
  /** Any connection or tests-catalog load/refresh failure, with a Retry that refetches the failed parts. */
  dataFailure: DataFailure | null;
}) {
  const run = connection.latestRun;
  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  const missingParameters = run?.assessment.missingParameters ?? [];
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner status="error" role="alert"
          title="Rippling data could not be refreshed and the tests catalog could not be loaded"
          description={dataFailure.connectionLoadedAt
            ? <>Showing connection results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />} />
      );
    }
    if (dataFailure.connectionRefetchFailed && dataFailure.testsRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <Banner status="warning" role="status" title="Rippling data and the tests catalog could not be refreshed"
          description={loadedAt ? <>Showing results loaded at <DateText value={loadedAt} withTime />.</> : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />} />
      );
    }
    if (dataFailure.connectionRefetchFailed) {
      return (
        <Banner status="warning" role="status" title="Rippling data could not be refreshed"
          description={dataFailure.connectionLoadedAt
            ? <>Showing results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />} />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <Banner status="warning" role="status" title="The tests catalog could not be refreshed"
          description={dataFailure.testsLoadedAt
            ? <>Showing test results loaded at <DateText value={dataFailure.testsLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />} />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <Banner status="error" role="alert" title="The tests catalog could not be loaded"
          description="Results for tests that read Rippling could not be loaded. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />} />
      );
    }
  }
  if (connection.disconnected) {
    return (
      <Banner status="warning" role="status" title="Rippling is disconnected"
        description={<span>Scheduled runs are stopped and earlier results stay. Reconnect Rippling on <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run the check again.</span>} />
    );
  }
  if (run?.failure) {
    const failure = FAILURES[run.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (missingScopes.length > 0) {
    return (
      <Banner status="warning" role="status" title={`Rippling did not grant ${missingScopes.join(", ")}`}
        description="What needs it is insufficient evidence until an admin adds the scope to the API token." />
    );
  }
  if (missingParameters.length > 0) {
    const names = missingParameters.map((name) => PARAMETER_NAMES[name] ?? name);
    return (
      <Banner status="warning" role="status" title={`${names.join(" and ")} not set`}
        description={(
          <span>
            Devices stay undecided and the check is insufficient evidence until an operator sets each one on{" "}
            <Link href={testHref(DEVICE_CHECK_RULE_ID)} hasUnderline>the test&apos;s Settings page</Link>.
          </span>
        )} />
    );
  }
  if (connection.roster && !connection.roster.complete) {
    return (
      <Banner status="warning" role="status" title="The roster was not read in full"
        description="Joiners and leavers are not listed, and the check is insufficient evidence, until a run reads every person." />
    );
  }
  return null;
}

function RipplingTestsTable({ rows, running }: { rows: readonly RipplingTestRow[]; running: boolean }) {
  const isNarrow = useIsNarrow();
  const resultCell = (row: RipplingTestRow) => {
    if (row.status === "loading") {
      return <Skeleton width="calc(var(--spacing-12) * 2)" height="var(--spacing-4)" />;
    }
    if (row.status === "unavailable" || row.result === null) {
      return <Text color="secondary">Not available</Text>;
    }
    return (
      <VStack gap={0.5}>
        <CheckResultBadge result={row.result} />
        {row.coverage && (
          <CoverageText
            coverage={row.coverage}
            detail={row.coverageReasons.length > 0 ? reasonText(row.coverageReasons) : undefined}
          />
        )}
      </VStack>
    );
  };
  const checkedTime = (row: RipplingTestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running && row.ruleId !== GOOGLE_LEAVERS_RULE_ID
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );
  const checkedCell = (row: RipplingTestRow) => {
    if (row.status === "loading") {
      return <Skeleton width="calc(var(--spacing-12) * 2)" height="var(--spacing-4)" />;
    }
    if (row.status === "unavailable") {
      return <Text color="secondary">Not available</Text>;
    }
    return row.checkedAt ? (
      <VStack gap={0.5}>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </VStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>;
  };
  const columns: TableColumn<RipplingTestRow>[] = isNarrow ? [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <VStack gap={1}>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          <Text type="supporting" color="secondary">
            {row.relation}{time && <> · {time}</>}
          </Text>
          <HStack gap={3} vAlign="center" wrap="wrap">
            {resultCell(row)}
            {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
          </HStack>
        </VStack>
      );
    },
  }] : [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <VStack gap={0.5}>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          <Text type="supporting" color="secondary">{row.relation}</Text>
        </VStack>
      ),
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];
  return (
    <Table aria-label="Rippling tests" data={[...rows]} idKey="ruleId"
      density="compact" dividers="rows" hasHover verticalAlign="middle" columns={columns} />
  );
}

function DevicesTable({ devices }: { devices: readonly RipplingDevice[] }) {
  const isNarrow = useIsNarrow();
  const device = (item: RipplingDevice) => (
    <VStack gap={0.5}>
      <Text weight="semibold">{item.serialNumber ?? item.deviceId}</Text>
      <Text type="supporting" color="secondary">{platformName(item.platform)}</Text>
    </VStack>
  );
  const person = (item: RipplingDevice) => item.workerEmail ?? <Text color="secondary">Not assigned</Text>;
  const synced = (item: RipplingDevice) => (item.lastMdmSyncAt ? <DateText value={item.lastMdmSyncAt} withTime /> : "Never");
  const standing = (item: RipplingDevice) => <LifecycleText kind="rippling_device" state={item.standing} />;
  const columns: TableColumn<RipplingDevice>[] = isNarrow ? [{
    key: "deviceId",
    header: "Device",
    width: proportional(1),
    renderCell: (item) => (
      <VStack gap={0.5}>
        <Text weight="semibold">{item.serialNumber ?? item.deviceId}</Text>
        <Text type="supporting" color="secondary">
          {platformName(item.platform)} · {item.workerEmail ?? "Not assigned"} · {item.lastMdmSyncAt
            ? <>Last sync <DateText value={item.lastMdmSyncAt} withTime /></> : "Never synced"}
        </Text>
        {standing(item)}
      </VStack>
    ),
  }] : [
    { key: "deviceId", header: "Device", width: proportional(1.2, { minWidth: 0 }), renderCell: device },
    { key: "workerEmail", header: "Person", width: proportional(1.4, { minWidth: 0 }), renderCell: person },
    { key: "lastMdmSyncAt", header: "Last sync", width: proportional(1.1, { minWidth: 0 }), renderCell: synced },
    { key: "standing", header: "Encryption", width: proportional(1, { minWidth: 0 }), renderCell: standing },
  ];
  return <Table aria-label="Rippling devices" data={[...devices]} idKey="deviceId" density="compact" dividers="rows" hasHover verticalAlign="middle" columns={columns} />;
}

function PeopleTable({ label, people, dateOf, dateHeader }: {
  label: string;
  people: readonly HrPerson[];
  dateOf: (person: HrPerson) => string | null;
  dateHeader: string;
}) {
  const isNarrow = useIsNarrow();
  const day = (person: HrPerson) => {
    const value = dateOf(person);
    return value ? <DateText value={value} /> : "Not set";
  };
  const role = (person: HrPerson) => [person.title, person.department].filter(Boolean).join(", ") || "Not set";
  const status = (person: HrPerson) => <LifecycleText kind="hr_person" state={person.status} />;
  const columns: TableColumn<HrPerson>[] = isNarrow ? [{
    key: "id",
    header: "Person",
    width: proportional(1),
    renderCell: (person) => (
      <VStack gap={0.5}>
        <Text weight="semibold">{personName(person)}</Text>
        <Text type="supporting" color="secondary">{day(person)} · {role(person)}</Text>
        {status(person)}
      </VStack>
    ),
  }] : [
    { key: "id", header: "Person", width: proportional(1.8, { minWidth: 0 }), renderCell: (person) => <Text weight="semibold">{personName(person)}</Text> },
    { key: "date", header: dateHeader, width: proportional(1, { minWidth: 0 }), renderCell: day },
    { key: "title", header: "Role", width: proportional(1.2, { minWidth: 0 }), renderCell: role },
    { key: "status", header: "Status", width: proportional(0.9, { minWidth: 0 }), renderCell: status },
  ];
  if (people.length === 0) return <Text as="p" color="secondary">Nobody in this period.</Text>;
  return <Table aria-label={label} data={[...people]} idKey="id" density="compact" dividers="rows" hasHover verticalAlign="middle" columns={columns} />;
}

/**
 * The joiners and leavers of a period the person chooses; no period is chosen for them. The list belongs to the
 * roster read at `asOf`, so a newer roster reads it again, and the tables show only while the fields name the period
 * they list.
 */
function JoinersAndLeavers({ access, asOf, complete }: { access: WorkspaceAccess; asOf: string; complete: boolean }) {
  const [from, setFrom] = useState<DateInputProps["value"]>(undefined);
  const [to, setTo] = useState<DateInputProps["value"]>(undefined);
  const [period, setPeriod] = useState<Period | null>(null);
  const queryClient = useQueryClient();
  const isNarrow = useIsNarrow();
  const fullWidth = isNarrow ? "100%" : undefined;
  const fromDay = dayOf(from);
  const toDay = dayOf(to);
  const toBeforeFrom = fromDay !== "" && toDay !== "" && toDay < fromDay;
  const shown = period !== null && period.from === fromDay && period.to === toDay;
  const query = useQuery({
    queryKey: ripplingConnectionKeys.joinersAndLeavers(access, asOf, period?.from ?? "", period?.to ?? ""),
    queryFn: async ({ signal }) => {
      try {
        return await loadRipplingJoinersAndLeavers(access, period!.from, period!.to, signal);
      } catch (error) {
        // The roster on screen says it was read in full; read the connection again so the page agrees with this answer.
        if (isRosterIncomplete(error)) {
          void queryClient.invalidateQueries({ queryKey: ripplingConnectionKeys.connection(access), exact: true });
        }
        throw error;
      }
    },
    enabled: period !== null && complete,
    retry: false,
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!fromDay || !toDay || toBeforeFrom) return;
    if (shown) void query.refetch();
    else setPeriod({ from: fromDay, to: toDay });
  }

  const fields = (
    <>
      <DateField label="From" value={from} onChange={setFrom} isDisabled={!complete} width={fullWidth} />
      <DateField label="To" value={to} onChange={setTo} isDisabled={!complete} width={fullWidth}
        status={complete && toBeforeFrom ? { type: "error", message: "The last day must be on or after the first." } : undefined} />
      <Button type="submit" label="Show" variant="secondary" isDisabled={!complete || !fromDay || !toDay || toBeforeFrom}
        isLoading={shown && query.isFetching} width={fullWidth} />
    </>
  );
  let result: ReactNode = null;
  if (!complete || (shown && isRosterIncomplete(query.error))) {
    result = <Text as="p" color="secondary">The latest roster was not read in full, so it lists nobody.</Text>;
  } else if (shown && query.isError) {
    result = (
      <Banner status="error" role="alert" title="Joiners and leavers could not be listed"
        endContent={<Button label="Retry" onClick={() => void query.refetch()} />} />
    );
  } else if (shown && query.data) {
    result = (
      <VStack gap={4}>
        <VStack gap={2}>
          <Heading level={3}>Joiners</Heading>
          <PeopleTable label="Joiners" people={query.data.joiners} dateOf={(person) => person.startDate} dateHeader="Start date" />
        </VStack>
        <VStack gap={2}>
          <Heading level={3}>Leavers</Heading>
          <PeopleTable label="Leavers" people={query.data.leavers} dateOf={(person) => person.endDate} dateHeader="End date" />
        </VStack>
      </VStack>
    );
  }
  return (
    <VStack gap={4}>
      <form noValidate onSubmit={submit} aria-label="Joiners and leavers period">
        {isNarrow ? <VStack gap={3}>{fields}</VStack> : <HStack gap={3} vAlign="end" wrap="wrap">{fields}</HStack>}
      </form>
      {result}
    </VStack>
  );
}

/** The Rippling company this workspace reads with an API token: its tests, devices, people roster and access. */
export default function RipplingConnection({ access, onHeaderAction }: {
  access: WorkspaceAccess;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const headingId = usePageHeadingId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(ripplingConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };
  const configured = load.kind === "ready" && load.connection.configured;
  const testsQuery = useQuery(ripplingTestsQuery(access, configured));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";
  const { isError: connectionErrored, refetch: refetchConnection } = query;
  const { isError: testsErrored, refetch: refetchTests } = testsQuery;
  const retryFailed = useCallback(() => {
    if (connectionErrored) void refetchConnection();
    if (testsErrored) void refetchTests();
  }, [connectionErrored, refetchConnection, testsErrored, refetchTests]);

  /** A started run and a saved schedule return the connection; it replaces the cached one. */
  const setConnection = useCallback(
    (connection: Connection) => {
      queryClient.setQueryData(ripplingConnectionKeys.connection(access), connection);
      void queryClient.invalidateQueries({ queryKey: ripplingConnectionKeys.tests(access), exact: true });
    },
    [access, queryClient],
  );
  const refresh = useCallback(
    () => {
      void queryClient.invalidateQueries({ queryKey: ripplingConnectionKeys.connection(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: ripplingConnectionKeys.tests(access), exact: true });
    },
    [access, queryClient],
  );
  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runRipplingCheck(access),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleRipplingCheck(access, intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "rippling", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done("Run started"),
      onError: (error) => {
        // An ended session or a refusal goes to the sign-in or the refusal through the query client's session scope.
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (error instanceof ControlApiError && (error.code === "rippling_run_in_progress" || error.code === "connector_disconnected")) {
          toast.failed(error.code === "rippling_run_in_progress" ? "A run is already in progress" : "Rippling is disconnected");
          refresh();
        } else {
          toast.failed("The Rippling check could not run.", { retry: runNow });
        }
      },
    });
  }, [startRun, refresh, toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  /** Saves the schedule on or off. The dialog shows its own failure; Disable schedule has no form, so a toast says it. */
  const changeSchedule = useCallback((change: ScheduleChange, fromDialog: boolean) => {
    setScheduleError("");
    saveSchedule(change, {
      onSuccess: () => {
        setEditingSchedule(false);
        toast.done(change.enabled ? "Schedule saved" : "Schedule turned off");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        const message = error instanceof ControlApiError && error.code === "connector_disconnected"
          ? "Rippling is disconnected" : "The schedule could not be saved. Try again.";
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        refresh();
      },
    });
  }, [saveSchedule, toast, refresh]);

  const confirmDisconnect = useCallback(() => {
    setDisconnectError("");
    mutateConnection(false, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done("Rippling is disconnected.");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        setDisconnectError("Rippling could not be disconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("Rippling is connected again."),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        toast.failed("Rippling could not be reconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const running = load.kind === "ready" && load.connection.running;
  const disconnected = load.kind === "ready" && load.connection.disconnected;
  const schedule = load.kind === "ready" ? load.connection.schedule : null;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  // DESIGN.md pattern 18: Run now before the first run, Run again after it.
  const runLabel = load.kind === "ready" && load.connection.latestRun ? "Run again" : "Run now";

  useEffect(() => {
    // While the schedule is off, Enable schedule is a visible secondary action; once on, Edit schedule and
    // Disable schedule sit in the header menu alongside links out and Disconnect (DESIGN.md pattern 18).
    onHeaderAction(configured ? (
      <>
        {!scheduleOn && (
          <Button label="Enable schedule" variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
        )}
        <Button label={runLabel} variant="secondary" isLoading={starting || running}
          isDisabled={starting || running || disconnected} onClick={runNow} />
        <PageHeaderMenu label="Rippling connection actions" items={[
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: "Disable schedule", isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          { label: "Open Setup check", href: views["setup-check"].href },
          { label: "Manage connectors", href: views.connectors.href },
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: "Reconnect", isDisabled: togglingConnection, onClick: reconnect }]
            : [{
              label: "Disconnect", variant: "destructive" as const, isDisabled: togglingConnection,
              onClick: () => {
                setDisconnectError("");
                setConfirmingDisconnect(true);
              },
            }]),
        ]} />
      </>
    ) : null);
  }, [
    configured, starting, running, disconnected, runNow, runLabel, onHeaderAction,
    scheduleOn, savingSchedule, intervalHours, openSchedule, changeSchedule, togglingConnection, reconnect,
  ]);
  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured
      ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
      : []),
    [load, testsQuery.data, catalogState],
  );

  if (load.kind === "loading") return <WorkspacePending view="rippling" />;
  if (load.kind === "error") {
    return (
      <Banner status="error" role="alert" title={<Heading level={2}>Could not load the Rippling connection</Heading>}
        description="The connection and the latest result could not be read. Try again."
        endContent={<Button label="Retry" onClick={() => refresh()} />} />
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <NotSetUp capability="Rippling" labelledBy={headingId} access={access}
        consequence="The people roster and the device disk encryption check cannot run until the server administrator connects a Rippling company with an API token." />
    );
  }

  const run = connection.latestRun;
  const assessment = run && !run.failure ? run.assessment : null;
  const inScope = assessment?.devices.filter((device) => device.standing !== "out_of_scope") ?? [];
  const { platforms, maxDaysSinceMdmSync } = connection.parameters;
  const roster = connection.roster;
  const count = (status: HrPerson["status"]) => roster?.people.filter((person) => person.status === status).length ?? 0;
  const platformsText = platforms === null
    ? "Not set"
    : platforms.length === 0
      ? "None"
      : platforms.map((platform) => platformName(platform)).join(", ");
  const syncWindowText = maxDaysSinceMdmSync === null
    ? "Not set"
    : maxDaysSinceMdmSync === 1 ? "1 day" : `${maxDaysSinceMdmSync} days`;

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

  return (
    <VStack gap={6}>
      <PageHeaderStatus>
        <ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />
      </PageHeaderStatus>

      <PageNotice connection={connection} dataFailure={dataFailure} />

      <section aria-label="Connection">
        <Panel>
          <ConnectionFacts>
            <MetadataListItem label="Company">1 company</MetadataListItem>
            <MetadataListItem label="Schedule">
              {connection.schedule?.enabled ? intervalText(connection.schedule.intervalHours) : "Off"}
            </MetadataListItem>
            <MetadataListItem label="Latest run">
              {connection.running ? <LifecycleText kind="connector_run" state="running" />
                : connection.latestRun ? <DateText value={connection.latestRun.finishedAt} withTime /> : "No run yet"}
            </MetadataListItem>
            <MetadataListItem label="Next run">
              {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
                : connection.disconnected ? "Stopped" : "Not scheduled"}
            </MetadataListItem>
          </ConnectionFacts>
        </Panel>
      </section>

      <Region title="Tests"
        meta={running
          ? <LifecycleText kind="connector_run" state="running" />
          : run ? <>Last run <DateText value={run.finishedAt} withTime /></> : undefined}
        description="Every test that runs on Rippling or reads Rippling's people roster. Open a test to inspect its history and settings.">
        <RipplingTestsTable rows={testRows} running={running} />
      </Region>

      <Region title="Devices"
        meta={assessment ? `${assessment.encrypted} of ${assessment.inScope} encrypted` : undefined}
        description={(
          <span>
            Managed, active devices on a platform in scope. Set platforms and sync window on{" "}
            <Link href={testHref(DEVICE_CHECK_RULE_ID)} hasUnderline>the device check&apos;s Settings page</Link>.
          </span>
        )}>
        <VStack gap={4}>
          <Panel>
            <ConnectionFacts>
              <MetadataListItem label="Platforms in scope">{platformsText}</MetadataListItem>
              <MetadataListItem label="Sync window">{syncWindowText}</MetadataListItem>
              {assessment && (
                <MetadataListItem label="Encrypted">{`${assessment.encrypted} of ${assessment.inScope}`}</MetadataListItem>
              )}
            </ConnectionFacts>
          </Panel>
          {!run ? (
            <Text as="p" color="secondary">No run yet. Choose Run now to read the company&apos;s people and devices.</Text>
          ) : inScope.length > 0 ? (
            <DevicesTable devices={inScope} />
          ) : null}
        </VStack>
      </Region>

      <Region title="People roster"
        meta={roster ? <>Read <DateText value={roster.asOf} withTime /></> : undefined}
        description="Each person's status, dates, work email, manager, department and title. No personal email, address, birth date or pay is read.">
        {!roster ? (
          <Text as="p" color="secondary">{`No run has read the roster yet. Choose ${runLabel} to read it.`}</Text>
        ) : !roster.complete ? (
          <Text as="p" color="secondary">The latest run did not read the roster in full, so it lists nobody.</Text>
        ) : (
          <Panel>
            <ConnectionFacts>
              <MetadataListItem label="People">{roster.people.length}</MetadataListItem>
              <MetadataListItem label="Active">{count("active")}</MetadataListItem>
              <MetadataListItem label="Not started">{count("not_started")}</MetadataListItem>
              <MetadataListItem label="Left">{count("leaver")}</MetadataListItem>
              {count("other") > 0 && <MetadataListItem label="Other">{count("other")}</MetadataListItem>}
            </ConnectionFacts>
          </Panel>
        )}
      </Region>

      {roster && (
        <Region title="Joiners and leavers"
          description="The people whose start or end date falls in a period, from the latest roster. Both days are included.">
          <JoinersAndLeavers access={access} asOf={roster.asOf} complete={roster.complete} />
        </Region>
      )}

      <Region title="Access" description="The read-only scopes the API token needs, and whether the latest run was allowed each one.">
        <Panel as="ul" layout="rows" aria-label="Rippling access">
          {connection.scopes.map((scope) => (
            <li key={scope.scope}>
              <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
                <VStack gap={1}>
                  <Text className="oc-machine-text">{scope.scope}</Text>
                  <Text type="supporting" color="secondary">{scope.purpose}</Text>
                </VStack>
                <LifecycleText kind="connector_scope" state={scope.granted === null ? "unchecked" : scope.granted ? "granted" : "missing"} />
              </HStack>
            </li>
          ))}
        </Panel>
      </Region>

      {editingSchedule && (
        <ScheduleDialog enabled={scheduleOn} intervalHours={intervalHours} busy={savingSchedule} error={scheduleError}
          subtitle="Scheduled runs read the company at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)} />
      )}

      {confirmingDisconnect && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && !togglingConnection) setConfirmingDisconnect(false); }}
          title="Disconnect Rippling?"
          description={[
            disconnectError,
            "No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later.",
          ].filter(Boolean).join(" ")}
          actionLabel="Disconnect"
          isActionLoading={togglingConnection}
          onAction={confirmDisconnect}
        />
      )}
    </VStack>
  );
}
