import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { useIsNarrow } from "../my-work/useIsNarrow";
import OktaScheduleDialog from "../okta-connection/OktaScheduleDialog";
import { evidenceHref } from "../overview-workflow/workflowState";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeaderDescription } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { useActionToast } from "../ui/feedback";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { ripplingConnectionKeys, ripplingConnectionQuery } from "./queries";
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

/** Rippling's platform names as its device inventory shows them. */
const PLATFORM_NAMES: Record<string, string> = { MACOS: "macOS", WINDOWS: "Windows", IOS: "iOS", IPADOS: "iPadOS" };

/** The research names of the check's parameters, as the setup guide titles them. */
const PARAMETER_NAMES: Record<string, string> = {
  inScopePlatforms: "Platforms in scope",
  maxDaysSinceMdmSync: "Sync window",
};

function platformName(platform: string | null): string {
  return platform ? PLATFORM_NAMES[platform] ?? platform : "Platform not reported";
}

function intervalText(hours: number): string {
  return hours === 1 ? "Every hour" : `Every ${hours} hours`;
}

function personName(person: HrPerson): string {
  return person.workEmail ?? person.id;
}

const isoDate = /^\d{4}-\d{2}-\d{2}$/;

function dayOf(value: DateInputProps["value"]): string {
  return typeof value === "string" && isoDate.test(value) ? value : "";
}

/**
 * The one notice the page shows, the most pressing first: a refresh that failed and left the
 * last result on screen, a disconnected connection, a run that read nothing, a scope Rippling
 * did not grant, a parameter that is not set, then a roster that was not read in full.
 */
function PageNotice({ connection, refreshFailure }: {
  connection: Connection;
  /** When the result on screen was loaded, and the way to read it again. */
  refreshFailure: { loadedAt: string; retry: () => void } | null;
}) {
  const run = connection.latestRun;
  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  const missingParameters = run?.assessment.missingParameters ?? [];
  if (refreshFailure) {
    return (
      <Banner status="warning" role="status" title="Rippling data could not be refreshed"
        description={<>Showing results loaded at <DateText value={refreshFailure.loadedAt} withTime />.</>}
        endContent={<Button label="Retry" onClick={refreshFailure.retry} />} />
    );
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
        description="Devices stay undecided and the check is insufficient evidence until the server administrator sets each one." />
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
      <VStack gap={1}>
        {device(item)}
        <Text type="supporting" color="secondary">{item.workerEmail ?? "Not assigned"}</Text>
        {standing(item)}
      </VStack>
    ),
  }] : [
    { key: "deviceId", header: "Device", width: proportional(1.2), renderCell: device },
    { key: "workerEmail", header: "Person", width: proportional(1.4), renderCell: person },
    { key: "lastMdmSyncAt", header: "Last sync", renderCell: synced },
    { key: "standing", header: "Encryption", renderCell: standing },
  ];
  return <Table aria-label="Rippling devices" data={[...devices]} idKey="deviceId" density="compact" dividers="rows" columns={columns} />;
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
  const columns: TableColumn<HrPerson>[] = isNarrow ? [{
    key: "id",
    header: "Person",
    width: proportional(1),
    renderCell: (person) => (
      <VStack gap={0.5}>
        <Text weight="semibold">{personName(person)}</Text>
        <Text type="supporting" color="secondary">{day(person)} · {role(person)}</Text>
      </VStack>
    ),
  }] : [
    { key: "id", header: "Person", width: proportional(1.8), renderCell: (person) => <Text weight="semibold">{personName(person)}</Text> },
    { key: "date", header: dateHeader, renderCell: day },
    { key: "title", header: "Role", width: proportional(1.2), renderCell: role },
    { key: "status", header: "Status", renderCell: (person) => <LifecycleText kind="hr_person" state={person.status} /> },
  ];
  if (people.length === 0) return <Text as="p" color="secondary">Nobody in this period.</Text>;
  return <Table aria-label={label} data={[...people]} idKey="id" density="compact" dividers="rows" columns={columns} />;
}

/** The joiners and leavers of a period the person chooses; no period is chosen for them. */
function JoinersAndLeavers({ access, complete }: { access: WorkspaceAccess; complete: boolean }) {
  const [from, setFrom] = useState<DateInputProps["value"]>(undefined);
  const [to, setTo] = useState<DateInputProps["value"]>(undefined);
  const [period, setPeriod] = useState<Period | null>(null);
  const isNarrow = useIsNarrow();
  const fullWidth = isNarrow ? "100%" : undefined;
  const fromDay = dayOf(from);
  const toDay = dayOf(to);
  const invalid = !fromDay || !toDay ? "Choose the first and the last day." : toDay < fromDay ? "The last day must be on or after the first." : null;
  const query = useQuery({
    queryKey: ripplingConnectionKeys.joinersAndLeavers(access, period?.from ?? "", period?.to ?? ""),
    queryFn: ({ signal }) => loadRipplingJoinersAndLeavers(access, period!.from, period!.to, signal),
    enabled: period !== null && complete,
    retry: false,
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!invalid) setPeriod({ from: fromDay, to: toDay });
  }

  const fields = (
    <>
      <DateField label="From" value={from} onChange={setFrom} isDisabled={!complete} width={fullWidth} />
      <DateField label="To" value={to} onChange={setTo} isDisabled={!complete} width={fullWidth} />
      <Button type="submit" label="Show" variant="secondary" isDisabled={!complete || invalid !== null}
        isLoading={period !== null && query.isFetching} width={fullWidth} />
    </>
  );
  const incomplete = !complete
    || (query.error instanceof ControlApiError && query.error.code === "roster_incomplete");
  let result: ReactNode = null;
  if (incomplete) {
    result = <Text as="p" color="secondary">The latest roster was not read in full, so it lists nobody.</Text>;
  } else if (period && query.isError) {
    result = (
      <Banner status="error" role="alert" title="Joiners and leavers could not be listed"
        endContent={<Button label="Retry" onClick={() => void query.refetch()} />} />
    );
  } else if (period && query.data) {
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
      {complete && invalid && (fromDay || toDay) ? <Text type="supporting" role="status">{invalid}</Text> : null}
      {result}
    </VStack>
  );
}

/** The Rippling company this workspace reads with an API token: its scopes, parameters, devices and people roster. */
export default function RipplingConnection({ access, onHeaderAction }: {
  access: WorkspaceAccess;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(ripplingConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };
  /** A started run and a saved schedule return the connection; it replaces the cached one. */
  const setConnection = useCallback(
    (connection: Connection) => queryClient.setQueryData(ripplingConnectionKeys.connection(access), connection),
    [access, queryClient],
  );
  const refresh = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: ripplingConnectionKeys.connection(access), exact: true }),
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

  const configured = load.kind === "ready" && load.connection.configured;
  const running = load.kind === "ready" && load.connection.running;
  const disconnected = load.kind === "ready" && load.connection.disconnected;
  const schedule = load.kind === "ready" ? load.connection.schedule : null;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  useEffect(() => {
    // While the schedule is off, Enable schedule is the visible step; once on, Edit schedule and
    // Disable schedule are in the menu (DESIGN.md pattern 18).
    onHeaderAction(configured ? (
      <>
        {!scheduleOn && (
          <Button label="Enable schedule" variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
        )}
        <Button label="Run now" variant="secondary" isLoading={starting || running}
          isDisabled={starting || running || disconnected} onClick={runNow} />
        {scheduleOn && (
          <MoreMenu label="Rippling connection actions" alignment="end" items={[
            { label: "Edit schedule", isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: "Disable schedule", isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
          ]} />
        )}
      </>
    ) : null);
  }, [configured, starting, running, disconnected, runNow, onHeaderAction, scheduleOn, savingSchedule, intervalHours, openSchedule, changeSchedule]);
  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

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
      <NotSetUp capability="Rippling" headingLevel={2} access={access}
        consequence="The people roster and the device disk encryption check cannot run until the server administrator connects a Rippling company with an API token." />
    );
  }

  const run = connection.latestRun;
  const assessment = run && !run.failure ? run.assessment : null;
  const inScope = assessment?.devices.filter((device) => device.standing !== "out_of_scope") ?? [];
  const { platforms, maxDaysSinceMdmSync } = connection.parameters;
  const roster = connection.roster;
  const count = (status: HrPerson["status"]) => roster?.people.filter((person) => person.status === status).length ?? 0;
  return (
    <VStack gap={6}>
      <PageHeaderDescription>
        People and the devices Rippling IT manages, read with an API token when you choose Run now and on the schedule you set.
      </PageHeaderDescription>
      <PageNotice connection={connection}
        refreshFailure={query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null} />
      <Region title="Connection"
        description="Open Compliance reads this company with an API token stored on the server and writes nothing to Rippling.">
        <Panel>
          <MetadataList orientation="horizontal">
            <MetadataListItem label="Connection">
              <ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />
            </MetadataListItem>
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
          </MetadataList>
        </Panel>
      </Region>

      <Region title="Scopes" description="The scopes the API token needs, and whether the latest run was allowed each one.">
        <Panel as="ul" layout="rows" aria-label="Rippling scopes">
          {connection.scopes.map((scope) => (
            <li key={scope.scope}>
              <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
                <VStack gap={1}>
                  <Text><Code size="inherit">{scope.scope}</Code></Text>
                  <Text type="supporting" color="secondary">{scope.purpose}</Text>
                </VStack>
                <LifecycleText kind="rippling_scope" state={scope.granted === null ? "unchecked" : scope.granted ? "granted" : "missing"} />
              </HStack>
            </li>
          ))}
        </Panel>
      </Region>

      <Region title="Check parameters"
        description="Set by the server administrator in the deployment settings. A device is not decided while either is not set.">
        <Panel>
          <MetadataList orientation="horizontal">
            <MetadataListItem label="Platforms in scope">
              {platforms ? platforms.map((platform) => platformName(platform)).join(", ") : "Not set"}
            </MetadataListItem>
            <MetadataListItem label="Sync window">
              {maxDaysSinceMdmSync === null ? "Not set" : maxDaysSinceMdmSync === 1 ? "1 day" : `${maxDaysSinceMdmSync} days`}
            </MetadataListItem>
          </MetadataList>
        </Panel>
      </Region>

      <Region title="Device disk encryption"
        meta={running
          ? <LifecycleText kind="connector_run" state="running" />
          : run ? <>Last run <DateText value={run.finishedAt} withTime /></> : undefined}
        description={running
          ? "A run is in progress. The result updates here when it ends."
          : "Every managed, active device on a platform in scope reports its disk encrypted and synced within the window."}>
        {!run ? (
          <Text as="p" color="secondary">No run yet. Choose Run now to read the company's people and devices.</Text>
        ) : (
          <VStack gap={4}>
            <HStack gap={4} vAlign="center" wrap="wrap">
              <CheckResultBadge result={run.outcome} />
              {assessment && <Text>{`${assessment.encrypted} of ${assessment.inScope} encrypted`}</Text>}
              <Link href={evidenceHref(run.checkId)} hasUnderline>Open check</Link>
            </HStack>
            {inScope.length > 0 && <DevicesTable devices={inScope} />}
          </VStack>
        )}
      </Region>

      <Region title="People roster"
        meta={roster ? <>Read <DateText value={roster.asOf} withTime /></> : undefined}
        description="Each person's status, dates, work email, manager, department and title. No personal email, address, birth date or pay is read.">
        {!roster ? (
          <Text as="p" color="secondary">No run has read the roster yet.</Text>
        ) : (
          <Panel>
            <MetadataList orientation="horizontal">
              <MetadataListItem label="People">{roster.people.length}</MetadataListItem>
              <MetadataListItem label="Active">{count("active")}</MetadataListItem>
              <MetadataListItem label="Not started">{count("not_started")}</MetadataListItem>
              <MetadataListItem label="Left">{count("leaver")}</MetadataListItem>
              <MetadataListItem label="Read in full">{roster.complete ? "Yes" : "No"}</MetadataListItem>
            </MetadataList>
          </Panel>
        )}
      </Region>

      {roster && (
        <Region title="Joiners and leavers"
          description="The people whose start or end date falls in a period, from the latest roster. Both days are included.">
          <JoinersAndLeavers access={access} complete={roster.complete} />
        </Region>
      )}

      {editingSchedule && (
        <OktaScheduleDialog enabled={scheduleOn} intervalHours={intervalHours} busy={savingSchedule} error={scheduleError}
          subtitle="Scheduled runs read the company at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)} />
      )}
    </VStack>
  );
}
