import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState, type FormEvent, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { resolveRunUnsetSettings } from "../connectors/runCoverage";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { isControlDate } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { ApiError, isAuthError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  FilterBar,
  InlineRow,
  MachineText,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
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
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const RIPPLING_MARK = { kind: "connector", id: "rippling" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };
type Period = { from: string; to: string };

const DEVICE_CHECK_RULE_ID = "rippling.device-disk-encryption";
const LEAVERS_END_DATE_RULE_ID = "rippling.leavers-have-end-date";
const GOOGLE_LEAVERS_RULE_ID = "google-workspace.leavers-suspended";
const SLACK_LEAVERS_RULE_ID = "slack.leavers-deactivated";

/** Every test that runs on Rippling or reads Rippling's people roster (IAN-431). */
const RIPPLING_TESTS = [
  {
    ruleId: DEVICE_CHECK_RULE_ID,
    get title() { return connectorText("providers.rippling.diskEncryptionOfComputersManagedThroughRippling"); },
    get relation() { return connectorText("providers.rippling.runsOnRippling"); },
  },
  {
    ruleId: LEAVERS_END_DATE_RULE_ID,
    get title() { return connectorText("providers.rippling.peopleWhoLeftHaveAnEndDateRecorded"); },
    get relation() { return connectorText("providers.rippling.runsOnRippling"); },
  },
  {
    ruleId: GOOGLE_LEAVERS_RULE_ID,
    get title() { return connectorText("providers.rippling.accountsOfPeopleWhoLeftAreSuspended"); },
    get relation() { return connectorText("providers.rippling.readsRipplingSPeopleRoster"); },
  },
  {
    ruleId: SLACK_LEAVERS_RULE_ID,
    get title() { return connectorText("providers.rippling.slackAccountsOfPeopleWhoLeftAreDeactivated"); },
    get relation() { return connectorText("providers.rippling.readsRipplingSPeopleRoster"); },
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
  unsetSettings?: readonly string[];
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
    get title() { return connectorText("providers.common.theAPITokenCouldNotBeRead"); },
    get description() { return connectorText("providers.rippling.nothingWasReadCheckThatOPENCOMPLIANCERIPPLING"); },
  },
  token_refused: {
    get title() { return connectorText("providers.rippling.ripplingRefusedTheAPIToken"); },
    get description() { return connectorText("providers.rippling.nothingWasReadTheTokenMayHaveBeen2"); },
  },
};

/** How much of the company the run read, as the shared coverage text words it. */
const COVERAGE_KINDS: Record<RipplingRun["assessment"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

/** Rippling's platform names as its device inventory shows them. */
const PLATFORM_NAMES: Record<string, string> = { MACOS: "macOS", get WINDOWS() { return connectorText("providers.common.windows"); }, IOS: "iOS", IPADOS: "iPadOS" };

/** The research names of the check's parameters, as the test Settings page titles them. */
const PARAMETER_NAMES: Record<string, string> = {
  get inScopePlatforms() { return connectorText("providers.common.platformsInScope"); },
  get maxDaysSinceMdmSync() { return connectorText("providers.rippling.syncWindow"); },
};

function platformName(platform: string | null): string {
  return platform ? PLATFORM_NAMES[platform] ?? platform : connectorText("providers.common.platformNotReported");
}

function personName(person: HrPerson): string {
  return person.workEmail ?? person.id;
}

function dayOf(value: DateInputProps["value"]): string {
  return isControlDate(value) ? value : "";
}

function isRosterIncomplete(error: unknown): boolean {
  return error instanceof ApiError && error.code === "roster_incomplete";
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
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;
    if (run && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      const scopeMatchesRun = scope !== undefined
        && (scope.checkId === run.checkId
          || (Number.isFinite(runFinishedAt) && timestampMs(scope.checkedAt) === runFinishedAt));
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        relation,
        status: "ready",
        result: run.outcome,
        coverage: COVERAGE_KINDS[run.assessment.coverage],
        coverageReasons: run.assessment.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          run.assessment.coverageReasons,
          scope,
          scopeMatchesRun,
          run.assessment.missingParameters,
          (name) => PARAMETER_NAMES[name] ?? name,
        ),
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
        unsetSettings: scope.unsetSettings,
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
      rows.push(toRow(entry.ruleId, entry.title, connectorText("providers.rippling.runsOnRippling")));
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
  const { t } = useTranslation("evidence-connectors");
  const run = connection.latestRun;
  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  const missingParameters = run?.assessment.missingParameters ?? [];
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.rippling.ripplingDataCouldNotBeRefreshedAndThe")}
          description={dataFailure.connectionLoadedAt
            ? <>{t("providers.common.showingConnectionResultsLoadedAt2")} <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : t("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed && dataFailure.testsRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <PageFailure
          kind="refresh"
          title={t("providers.rippling.ripplingDataAndTheTestsCatalogCouldNot")}
          loadedAt={loadedAt ?? undefined}
          description={loadedAt ? undefined : t("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={t("providers.rippling.ripplingDataCouldNotBeRefreshed")}
          loadedAt={dataFailure.connectionLoadedAt ?? undefined}
          description={dataFailure.connectionLoadedAt ? undefined : t("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={t("providers.common.theTestsCatalogCouldNotBeRefreshed")}
          loadedAt={dataFailure.testsLoadedAt ?? undefined}
          description={dataFailure.testsLoadedAt ? undefined : t("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.common.theTestsCatalogCouldNotBeLoaded")}
          description={t("providers.rippling.resultsForTestsThatReadRipplingCouldNot")}
          onRetry={dataFailure.retry}
        />
      );
    }
  }
  if (connection.disconnected) {
    return (
      <Banner status="warning" role="status" title={t("providers.rippling.ripplingIsDisconnected")}
        description={<>{t("providers.rippling.scheduledRunsAreStoppedAndEarlierResultsStay10")} <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.common.toRunTheCheckAgain")}</>} />
    );
  }
  if (run?.failure) {
    const failure = FAILURES[run.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (missingScopes.length > 0) {
    return (
      <Banner status="warning" role="status" title={t("providers.rippling.ripplingDidNotGrant", { v0: missingScopes.join(", ") })}
        description={t("providers.rippling.whatNeedsItIsInsufficientEvidenceUntilAn")} />
    );
  }
  if (missingParameters.length > 0) {
    const names = missingParameters.map((name) => PARAMETER_NAMES[name] ?? name);
    return (
      <Banner status="warning" role="status" title={t("providers.common.notSet2", { v0: names.join(t("providers.common.and2")) })}
        description={(
          <>
            {t("providers.rippling.devicesStayUndecidedAndTheCheckIsInsufficient")}{" "}
            <TextLink href={testHref(DEVICE_CHECK_RULE_ID)}>{t("providers.common.theTestAposSSettingsPage")}</TextLink>.
          </>
        )} />
    );
  }
  if (connection.roster && !connection.roster.complete) {
    return (
      <Banner status="warning" role="status" title={t("providers.rippling.theRosterWasNotReadInFull")}
        description={t("providers.rippling.joinersAndLeaversAreNotListedAndThe")} />
    );
  }
  return null;
}

function RipplingTestsTable({ rows, running }: { rows: readonly RipplingTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const resultCell = (row: RipplingTestRow) => {
    if (row.status === "loading") {
      return <CellPendingSkeleton />;
    }
    if (row.status === "unavailable" || row.result === null) {
      return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    }
    return (
      <TightStack>
        <CheckResultBadge result={row.result} />
        {row.coverage && (
          <CoverageText
            coverage={row.coverage}
            detail={row.coverageReasons.length > 0 ? reasonText(row.coverageReasons, row.unsetSettings) : undefined}
          />
        )}
      </TightStack>
    );
  };
  const checkedTime = (row: RipplingTestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running && row.ruleId !== GOOGLE_LEAVERS_RULE_ID && row.ruleId !== SLACK_LEAVERS_RULE_ID
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );
  const checkedCell = (row: RipplingTestRow) => {
    if (row.status === "loading") {
      return <CellPendingSkeleton />;
    }
    if (row.status === "unavailable") {
      return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    }
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>;
  };
  const narrowColumns: TableColumn<RipplingTestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          <Text type="supporting" color="secondary">
            {row.relation}{time && <> · {time}</>}
          </Text>
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<RipplingTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          <Text type="supporting" color="secondary">{row.relation}</Text>
        </TightStack>
      ),
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.rippling.ripplingTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function DevicesTable({ devices }: { devices: readonly RipplingDevice[] }) {
  const { t } = useTranslation("evidence-connectors");
  const device = (item: RipplingDevice) => (
    <TightStack>
      <Text weight="semibold">{item.serialNumber ?? item.deviceId}</Text>
      <Text type="supporting" color="secondary">{platformName(item.platform)}</Text>
    </TightStack>
  );
  const person = (item: RipplingDevice) => item.workerEmail ?? <Text color="secondary">{t("providers.common.notAssigned")}</Text>;
  const synced = (item: RipplingDevice) => (item.lastMdmSyncAt ? <DateText value={item.lastMdmSyncAt} withTime /> : t("providers.common.never"));
  const standing = (item: RipplingDevice) => <LifecycleText kind="rippling_device" state={item.standing} />;
  const narrowColumns: TableColumn<RipplingDevice>[] = [{
    key: "deviceId",
    header: t("providers.common.device"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold">{item.serialNumber ?? item.deviceId}</Text>
        <Text type="supporting" color="secondary">
          {platformName(item.platform)} · {item.workerEmail ?? t("providers.common.notAssigned")} · {item.lastMdmSyncAt
            ? <>{t("providers.common.lastSync")} <DateText value={item.lastMdmSyncAt} withTime /></> : t("providers.common.neverSynced")}
        </Text>
        {standing(item)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<RipplingDevice>[] = [
    { key: "deviceId", header: t("providers.common.device"), width: proportional(1.2, { minWidth: 0 }), renderCell: device },
    { key: "workerEmail", header: t("providers.common.person"), width: proportional(1.4, { minWidth: 0 }), renderCell: person },
    { key: "lastMdmSyncAt", header: t("providers.common.lastSync"), width: proportional(1.1, { minWidth: 0 }), renderCell: synced },
    { key: "standing", header: t("providers.common.encryption"), width: proportional(1, { minWidth: 0 }), renderCell: standing },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.rippling.ripplingDevices")}
      data={devices}
      idKey="deviceId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function PeopleTable({ label, people, dateOf, dateHeader }: {
  label: string;
  people: readonly HrPerson[];
  dateOf: (person: HrPerson) => string | null;
  dateHeader: string;
}) {
  const { t } = useTranslation("evidence-connectors");
  const day = (person: HrPerson) => {
    const value = dateOf(person);
    return value ? <DateText value={value} /> : t("providers.common.notSet");
  };
  const role = (person: HrPerson) => [person.title, person.department].filter(Boolean).join(", ") || t("providers.common.notSet");
  const status = (person: HrPerson) => <LifecycleText kind="hr_person" state={person.status} />;
  const narrowColumns: TableColumn<HrPerson>[] = [{
    key: "id",
    header: t("providers.common.person"),
    width: proportional(1),
    renderCell: (person) => (
      <TightStack>
        <Text weight="semibold">{personName(person)}</Text>
        <Text type="supporting" color="secondary">{day(person)} · {role(person)}</Text>
        {status(person)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<HrPerson>[] = [
    { key: "id", header: t("providers.common.person"), width: proportional(1.8, { minWidth: 0 }), renderCell: (person) => <Text weight="semibold">{personName(person)}</Text> },
    { key: "date", header: dateHeader, width: proportional(1, { minWidth: 0 }), renderCell: day },
    { key: "title", header: t("providers.rippling.role"), width: proportional(1.2, { minWidth: 0 }), renderCell: role },
    { key: "status", header: t("providers.common.status"), width: proportional(0.9, { minWidth: 0 }), renderCell: status },
  ];
  if (people.length === 0) return <Text as="p" color="secondary">{t("providers.rippling.nobodyInThisPeriod")}</Text>;
  return (
    <RegisterTable
      kind="log"
      aria-label={label}
      data={people}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * The joiners and leavers of a period the person chooses; no period is chosen for them. The list belongs to the
 * roster read at `asOf`, so a newer roster reads it again, and the tables show only while the fields name the period
 * they list.
 */
function JoinersAndLeavers({ access, asOf, complete }: { access: WorkspaceAccess; asOf: string; complete: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const [from, setFrom] = useState<DateInputProps["value"]>(undefined);
  const [to, setTo] = useState<DateInputProps["value"]>(undefined);
  const [period, setPeriod] = useState<Period | null>(null);
  const queryClient = useQueryClient();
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

  let result: ReactNode = null;
  if (!complete || (shown && isRosterIncomplete(query.error))) {
    result = <Text as="p" color="secondary">{t("providers.rippling.theLatestRosterWasNotReadInFull")}</Text>;
  } else if (shown && query.isError) {
    result = (
      <PageFailure
        kind="load"
        title={t("providers.rippling.joinersAndLeaversCouldNotBeListed")}
        onRetry={() => void query.refetch()}
      />
    );
  } else if (shown && query.data) {
    result = (
      <ContentStack>
        <TightStack>
          <Heading level={3}>{t("providers.rippling.joiners")}</Heading>
          <PeopleTable label={t("providers.rippling.joiners")} people={query.data.joiners} dateOf={(person) => person.startDate} dateHeader={t("providers.common.startDate")} />
        </TightStack>
        <TightStack>
          <Heading level={3}>{t("providers.rippling.leavers")}</Heading>
          <PeopleTable label={t("providers.rippling.leavers")} people={query.data.leavers} dateOf={(person) => person.endDate} dateHeader={t("providers.rippling.endDate")} />
        </TightStack>
      </ContentStack>
    );
  }
  return (
    <ContentStack>
      <form noValidate onSubmit={submit} aria-label={t("providers.rippling.joinersAndLeaversPeriod")}>
        <FilterBar>
          <DateField label={t("providers.rippling.from")} utcSuffix={false} value={from} onChange={setFrom} isDisabled={!complete} />
          <DateField label={t("providers.rippling.to")} utcSuffix={false} value={to} onChange={setTo} isDisabled={!complete}
            status={complete && toBeforeFrom ? { type: "error", message: t("providers.rippling.theLastDayMustBeOnOrAfter") } : undefined} />
          <Button type="submit" label={t("providers.rippling.show")} variant="secondary" isDisabled={!complete || !fromDay || !toDay || toBeforeFrom}
            isLoading={shown && query.isFetching} />
        </FilterBar>
      </form>
      {result}
    </ContentStack>
  );
}

/** The Rippling company this workspace reads with an API token: its tests, devices, people roster and access. */
export default function RipplingConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const removal = useConnectionRemoval(access, "rippling");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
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
      onSuccess: () => toast.done(t("providers.common.runStarted")),
      onError: (error) => {
        // An ended session or a refusal goes to the sign-in or the refusal through the query client's session scope.
        if (isAuthError(error)) return;
        if (error instanceof ApiError && (error.code === "rippling_run_in_progress" || error.code === "connector_disconnected")) {
          toast.failed(error.code === "rippling_run_in_progress" ? t("providers.common.aRunIsAlreadyInProgress2") : t("providers.rippling.ripplingIsDisconnected"));
          refresh();
        } else {
          toast.failed(t("providers.rippling.theRipplingCheckCouldNotRun"), { retry: runNow });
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
        toast.done(change.enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = error instanceof ApiError && error.code === "connector_disconnected"
          ? t("providers.rippling.ripplingIsDisconnected") : t("providers.common.theScheduleCouldNotBeSavedTryAgain");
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
        toast.done(t("providers.rippling.ripplingIsDisconnected2"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(t("providers.rippling.ripplingCouldNotBeDisconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.rippling.ripplingIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(t("providers.rippling.ripplingCouldNotBeReconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  const testRows = load.kind === "ready" && load.connection.configured
    ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
    : [];

  if (load.kind === "loading") return <WorkspacePending view="rippling" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={RIPPLING_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.rippling.couldNotLoadTheRipplingConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultCouldNot")}
          onRetry={() => refresh()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={RIPPLING_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="rippling"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.rippling.thePeopleRosterAndTheDeviceDiskEncryption")}
        />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  // DESIGN.md pattern 18: Run now before the first run, Run again after it.
  const runLabel = connection.latestRun ? t("providers.common.runAgain2") : t("providers.common.runNow");

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button label={t("providers.common.enableSchedule")} variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
      )}
      <Button label={runLabel} variant="secondary" isLoading={starting || running}
        isDisabled={starting || running || disconnected} onClick={runNow} />
      <PageHeaderMenu label={t("providers.rippling.ripplingConnectionActions")} items={[
        ...(scheduleOn ? [
          { label: t("providers.common.editSchedule"), isDisabled: savingSchedule || disconnected, onClick: openSchedule },
          {
            label: t("providers.common.disableSchedule"), isDisabled: savingSchedule,
            onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
          },
          { type: "divider" as const },
        ] : []),
        ...connectionHeaderLinks,
        { type: "divider" as const },
        ...(disconnected
          ? [{ label: t("providers.common.reconnect"), isDisabled: togglingConnection, onClick: reconnect }]
          : [{
            label: t("providers.common.disconnect"), variant: "destructive" as const, isDisabled: togglingConnection,
            onClick: () => {
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          }]),
        ...removal.items(disconnected),
      ]} />
    </>
  );

  const run = connection.latestRun;
  const assessment = run && !run.failure ? run.assessment : null;
  const inScope = assessment?.devices.filter((device) => device.standing !== "out_of_scope") ?? [];
  const { platforms, maxDaysSinceMdmSync } = connection.parameters;
  const roster = connection.roster;
  const count = (status: HrPerson["status"]) => roster?.people.filter((person) => person.status === status).length ?? 0;
  const platformsText = platforms === null
    ? t("providers.common.notSet")
    : platforms.length === 0
      ? t("providers.common.none")
      : platforms.map((platform) => platformName(platform)).join(", ");
  const syncWindowText = maxDaysSinceMdmSync === null
    ? t("providers.common.notSet")
    : t("providers.common.days2", { count: maxDaysSinceMdmSync, amount: connectorCount(maxDaysSinceMdmSync) });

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
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.schedule")}>
          {connection.schedule?.enabled ? intervalText(connection.schedule.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {connection.running ? <LifecycleText kind="connector_run" state="running" />
            : connection.latestRun ? <DateText value={connection.latestRun.finishedAt} withTime /> : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
            : connection.disconnected ? t("providers.common.stopped") : t("providers.common.notScheduled")}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {removal.dialog}
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog enabled={scheduleOn} intervalHours={intervalHours} busy={savingSchedule} error={scheduleError}
          subtitle={t("providers.rippling.scheduledRunsReadTheCompanyAtThisInterval")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)} />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.rippling.disconnectRippling")}
          description={t("providers.common.noNewRunStartsIncludingScheduledRunsEvery")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="connection"
      mark={RIPPLING_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<PageNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={t("providers.rippling.everyTestThatRunsOnRipplingOrReads")}>
        <RipplingTestsTable rows={testRows} running={running} />
      </Region>

      <Region title={t("providers.common.devices")}
        description={(
          <>
            {t("providers.rippling.managedActiveDevicesOnAPlatformInScope")}{" "}
            <TextLink href={testHref(DEVICE_CHECK_RULE_ID)}>{t("providers.rippling.theDeviceCheckAposSSettingsPage")}</TextLink>.
          </>
        )}>
        <Facts placement="page">
          <MetadataListItem label={t("providers.common.platformsInScope")}>{platformsText}</MetadataListItem>
          <MetadataListItem label={t("providers.rippling.syncWindow")}>{syncWindowText}</MetadataListItem>
          {assessment && (
            <MetadataListItem label={t("providers.common.encrypted")}>{t("providers.common.of2", { v0: connectorCount(assessment.encrypted), v1: connectorCount(assessment.inScope) })}</MetadataListItem>
          )}
        </Facts>
        {!run ? (
          <Text as="p" color="secondary">{t("providers.rippling.noRunYetChooseRunNowToRead5")}</Text>
        ) : inScope.length > 0 ? (
          <DevicesTable devices={inScope} />
        ) : null}
      </Region>

      <Region title={t("providers.rippling.peopleRoster")}
        meta={roster ? <>{t("providers.rippling.read")} <DateText value={roster.asOf} withTime /></> : undefined}
        description={t("providers.rippling.eachPersonSStatusDatesWorkEmailManager")}>
        {!roster ? (
          <Text as="p" color="secondary">{t("providers.rippling.noRunHasReadTheRosterYetChoose", { v0: runLabel })}</Text>
        ) : !roster.complete ? (
          <Text as="p" color="secondary">{t("providers.rippling.theLatestRunDidNotReadTheRoster")}</Text>
        ) : (
          <Facts placement="page">
            <MetadataListItem label={t("providers.common.people2")}>{roster.people.length}</MetadataListItem>
            <MetadataListItem label={t("providers.common.active")}>{count("active")}</MetadataListItem>
            <MetadataListItem label={t("providers.common.notStarted")}>{count("not_started")}</MetadataListItem>
            <MetadataListItem label={t("providers.common.left")}>{count("leaver")}</MetadataListItem>
            {count("other") > 0 && <MetadataListItem label={t("providers.common.other")}>{count("other")}</MetadataListItem>}
          </Facts>
        )}
      </Region>

      {roster && (
        <Region title={t("providers.rippling.joinersAndLeavers")}
          description={t("providers.rippling.thePeopleWhoseStartOrEndDateFalls")}>
          <JoinersAndLeavers access={access} asOf={roster.asOf} complete={roster.complete} />
        </Region>
      )}

      <Region title={t("providers.common.access")} description={t("providers.rippling.theReadOnlyScopesTheAPITokenNeeds")}>
        <Rows aria-label={t("providers.rippling.ripplingAccess")}>
          {connection.scopes.map((scope) => (
            <ListItem
              key={scope.scope}
              label={<MachineText>{scope.scope}</MachineText>}
              description={scope.purpose}
              endContent={<LifecycleText kind="connector_scope" state={scope.granted === null ? "unchecked" : scope.granted ? "granted" : "missing"} />}
            />
          ))}
        </Rows>
      </Region>
    </Page>
  );
}
