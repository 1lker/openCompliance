import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { isControlDate } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  Facts,
  FilterBar,
  InlineFacts,
  MachineText,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type {
  HrAssessment,
  HrJoinersAndLeavers,
  HrMissingField,
  HrPerson,
  HrPersonResult,
  HrRoster,
} from "./transport";

type Period = { from: string; to: string };

export type PeriodFailure = {
  kind: "invalid_period" | "load_failed" | "refetch_failed";
  loadedAt: string | null;
  retry: () => void;
};

const MISSING_FIELD_LABELS: Record<HrMissingField, string> = {
  status: "status",
  start_date: "start date",
  work_email: "work email",
};

function dayOf(value: DateInputProps["value"]): string {
  return isControlDate(value) ? value : "";
}

function isRosterIncomplete(error: unknown): boolean {
  return error instanceof ApiError && error.code === "roster_incomplete";
}

function isInvalidPeriod(error: unknown): boolean {
  return error instanceof ApiError && error.status === 400;
}

function missingSummary(person: HrPersonResult): string | null {
  if (person.missingFields.length === 0) return null;
  const sourceStatus = person.sourceStatus.trim();
  const hasUnrecognizedStatus = person.missingFields.includes("status") && sourceStatus !== "";
  const missingLabels = person.missingFields
    .filter((field) => !(field === "status" && hasUnrecognizedStatus))
    .map((field) => MISSING_FIELD_LABELS[field]);
  const parts: string[] = [];
  if (hasUnrecognizedStatus) {
    parts.push(`Unrecognized status (${sourceStatus})`);
  }
  if (missingLabels.length > 0) {
    parts.push(`Missing ${missingLabels.join(", ")}`);
  }
  return parts.join("; ");
}

function personDisplayName(person: { workEmail: string | null; id: string }): ReactNode {
  if (person.workEmail) return <BreakAtSeparators value={person.workEmail} />;
  return <MachineText as="span"><BreakAtSeparators value={person.id} /></MachineText>;
}

function RosterPeopleTable({
  providerName,
  people,
}: {
  providerName: string;
  people: readonly HrPersonResult[];
}) {
  const personCell = (person: HrPersonResult) => (
    <Text weight="semibold">{personDisplayName(person)}</Text>
  );

  const statusCell = (person: HrPersonResult) => (
    <LifecycleText kind="hr_person" state={person.status} />
  );

  const startDateCell = (person: HrPersonResult) => (
    person.startDate ? <DateText value={person.startDate} /> : <Text color="secondary">Not recorded</Text>
  );

  const endDateCell = (person: HrPersonResult) => (
    person.endDate
      ? <DateText value={person.endDate} />
      : person.status === "leaver"
        ? <Text color="secondary">Not recorded</Text>
        : <Text color="secondary">—</Text>
  );

  const missingCell = (person: HrPersonResult) => {
    const missing = missingSummary(person);
    return missing ? <Text>{missing}</Text> : <Text color="secondary">None</Text>;
  };

  const narrowColumns: TableColumn<HrPersonResult>[] = [{
    key: "person",
    header: "Person",
    width: proportional(1),
    renderCell: (person) => {
      const missing = missingSummary(person);
      return (
        <TightStack>
          <Text weight="semibold">{personDisplayName(person)}</Text>
          <InlineFacts
            items={[
              person.startDate ? <>Started <DateText value={person.startDate} /></> : "No start date",
              person.endDate ? <>Ended <DateText value={person.endDate} /></> : null,
              missing,
            ]}
          />
          {statusCell(person)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<HrPersonResult>[] = [
    { key: "person", header: "Person", width: proportional(1.7, { minWidth: 0 }), renderCell: personCell },
    { key: "status", header: "Status", width: proportional(0.9, { minWidth: 0 }), renderCell: statusCell },
    { key: "startDate", header: "Start date", width: proportional(0.9, { minWidth: 0 }), renderCell: startDateCell },
    { key: "endDate", header: "End date", width: proportional(0.9, { minWidth: 0 }), renderCell: endDateCell },
    { key: "missingFields", header: "Missing fields", width: proportional(1.2, { minWidth: 0 }), renderCell: missingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={`${providerName} people roster`}
      data={people}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function PeriodPeopleTable({
  label,
  people,
  dateOf,
  dateHeader,
}: {
  label: string;
  people: readonly HrPerson[];
  dateOf: (person: HrPerson) => string | null;
  dateHeader: string;
}) {
  const day = (person: HrPerson) => {
    const value = dateOf(person);
    return value ? <DateText value={value} /> : <Text color="secondary">Not recorded</Text>;
  };
  const role = (person: HrPerson) => [person.title, person.department].filter(Boolean).join(", ") || "Not recorded";
  const status = (person: HrPerson) => <LifecycleText kind="hr_person" state={person.status} />;

  const narrowColumns: TableColumn<HrPerson>[] = [{
    key: "id",
    header: "Person",
    width: proportional(1),
    renderCell: (person) => (
      <TightStack>
        <Text weight="semibold">{personDisplayName(person)}</Text>
        <InlineFacts items={[day(person), role(person)]} />
        {status(person)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<HrPerson>[] = [
    { key: "id", header: "Person", width: proportional(1.8, { minWidth: 0 }), renderCell: (person) => <Text weight="semibold">{personDisplayName(person)}</Text> },
    { key: "date", header: dateHeader, width: proportional(1, { minWidth: 0 }), renderCell: day },
    { key: "title", header: "Role", width: proportional(1.2, { minWidth: 0 }), renderCell: role },
    { key: "status", header: "Status", width: proportional(0.9, { minWidth: 0 }), renderCell: status },
  ];

  if (people.length === 0) return <Text color="secondary">Nobody in this period.</Text>;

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

function JoinersAndLeaversRegion({
  providerName,
  asOf,
  complete,
  connectionQueryKey,
  joinersAndLeaversQueryKey,
  loadJoinersAndLeavers,
  onPeriodFailureChange,
}: {
  providerName: string;
  asOf: string;
  complete: boolean;
  connectionQueryKey: readonly unknown[];
  joinersAndLeaversQueryKey: (asOf: string, from: string, to: string) => readonly unknown[];
  loadJoinersAndLeavers: (from: string, to: string, signal: AbortSignal) => Promise<HrJoinersAndLeavers>;
  onPeriodFailureChange: (failure: PeriodFailure | null) => void;
}) {
  const [from, setFrom] = useState<DateInputProps["value"]>(undefined);
  const [to, setTo] = useState<DateInputProps["value"]>(undefined);
  const [period, setPeriod] = useState<Period | null>(null);
  const queryClient = useQueryClient();
  const fromDay = dayOf(from);
  const toDay = dayOf(to);
  const toBeforeFrom = fromDay !== "" && toDay !== "" && toDay < fromDay;
  const shown = period !== null && period.from === fromDay && period.to === toDay;

  const query = useQuery({
    queryKey: joinersAndLeaversQueryKey(asOf, period?.from ?? "", period?.to ?? ""),
    queryFn: async ({ signal }) => {
      try {
        return await loadJoinersAndLeavers(period!.from, period!.to, signal);
      } catch (error) {
        if (isRosterIncomplete(error)) {
          void queryClient.invalidateQueries({ queryKey: connectionQueryKey, exact: true });
        }
        throw error;
      }
    },
    enabled: period !== null && complete,
    retry: false,
  });

  const refetchRef = useRef(query.refetch);
  refetchRef.current = query.refetch;
  const stableRetry = useCallback(() => {
    void refetchRef.current();
  }, []);

  const rosterIncompleteError = shown && isRosterIncomplete(query.error);
  const invalidPeriodError = shown && isInvalidPeriod(query.error);
  const showTables = complete && shown && !rosterIncompleteError && !invalidPeriodError && Boolean(query.data);
  const regionLoadedAt = showTables && query.dataUpdatedAt > 0
    ? new Date(query.dataUpdatedAt).toISOString()
    : null;

  const failureKind: PeriodFailure["kind"] | null = !complete || !shown || !query.isError || rosterIncompleteError
    ? null
    : invalidPeriodError
      ? "invalid_period"
      : query.data
        ? "refetch_failed"
        : "load_failed";
  const failureLoadedAt = failureKind === "refetch_failed" ? regionLoadedAt : null;

  useEffect(() => {
    if (!failureKind) {
      onPeriodFailureChange(null);
      return;
    }
    onPeriodFailureChange({
      kind: failureKind,
      loadedAt: failureLoadedAt,
      retry: stableRetry,
    });
  }, [failureKind, failureLoadedAt, onPeriodFailureChange, stableRetry]);

  useEffect(() => () => {
    onPeriodFailureChange(null);
  }, [onPeriodFailureChange]);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!fromDay || !toDay || toBeforeFrom) return;
    if (shown) void query.refetch();
    else setPeriod({ from: fromDay, to: toDay });
  }

  let result: ReactNode = null;
  if (!complete || rosterIncompleteError) {
    result = <Text color="secondary">The latest roster was not read in full, so joiners and leavers cannot be listed.</Text>;
  } else if (showTables && query.data) {
    result = (
      <ContentStack>
        <TightStack>
          <Heading level={3}>Joiners</Heading>
          <PeriodPeopleTable label="Joiners" people={query.data.joiners} dateOf={(person) => person.startDate} dateHeader="Start date" />
        </TightStack>
        <TightStack>
          <Heading level={3}>Leavers</Heading>
          <PeriodPeopleTable label="Leavers" people={query.data.leavers} dateOf={(person) => person.endDate} dateHeader="End date" />
        </TightStack>
      </ContentStack>
    );
  }

  return (
    <Region
      title="Joiners and leavers"
      meta={regionLoadedAt ? <>Loaded <DateText value={regionLoadedAt} withTime /></> : undefined}
      description={`People whose start or end date falls in a period, from the latest ${providerName} roster. Both days are included.`}
    >
      <ContentStack>
        <form noValidate onSubmit={submit} aria-label="Joiners and leavers period">
          <FilterBar>
            <DateField label="From" utcSuffix={false} value={from} onChange={setFrom} isDisabled={!complete} />
            <DateField
              label="To"
              utcSuffix={false}
              value={to}
              onChange={setTo}
              isDisabled={!complete}
              status={complete && toBeforeFrom ? { type: "error", message: "The last day must be on or after the first." } : undefined}
            />
            <Button
              type="submit"
              label="Show"
              variant="secondary"
              isDisabled={!complete || !fromDay || !toDay || toBeforeFrom}
              isLoading={shown && query.isFetching}
            />
          </FilterBar>
        </form>
        {result}
      </ContentStack>
    </Region>
  );
}

/**
 * Shared HR people roster summary, evaluated people records (missing fields first, then leavers and active),
 * and the period query for joiners and leavers.
 */
export default function HrRosterRegion({
  providerName,
  peopleNoun,
  rosterDescription,
  roster,
  latestRun: run,
  runLabel,
  connectionQueryKey,
  joinersAndLeaversQueryKey,
  loadJoinersAndLeavers,
  onPeriodFailureChange,
}: {
  providerName: string;
  peopleNoun: string;
  rosterDescription: string;
  roster: HrRoster | null;
  latestRun: { failure: string | null; assessment: HrAssessment } | null;
  runLabel: string;
  connectionQueryKey: readonly unknown[];
  joinersAndLeaversQueryKey: (asOf: string, from: string, to: string) => readonly unknown[];
  loadJoinersAndLeavers: (from: string, to: string, signal: AbortSignal) => Promise<HrJoinersAndLeavers>;
  onPeriodFailureChange: (failure: PeriodFailure | null) => void;
}) {
  const assessment = run && run.failure === null ? run.assessment : null;
  const completeAssessment = assessment && assessment.rosterComplete ? assessment : null;

  const fourthSummary = completeAssessment
    ? completeAssessment.notStarted > 0 && completeAssessment.other > 0
      ? {
        label: "Not started · Other",
        value: `${completeAssessment.notStarted} not started · ${completeAssessment.other} other`,
      }
      : completeAssessment.other > 0
        ? { label: "Other status", value: completeAssessment.other }
        : { label: "Not started", value: completeAssessment.notStarted }
    : null;

  return (
    <>
      <Region
        title="People roster"
        meta={roster ? <>Read <DateText value={roster.asOf} withTime /></> : undefined}
        description={rosterDescription}
      >
        {!run ? (
          <Text color="secondary">{`No run has read the roster yet. Choose ${runLabel} to read ${providerName} ${peopleNoun}.`}</Text>
        ) : !completeAssessment ? (
          <Text color="secondary">
            {run.failure !== null
              ? `The latest run could not read ${peopleNoun} from ${providerName}, so no roster is recorded.`
              : assessment?.coverage === "complete" && assessment.totalPeople === 0
                ? `${providerName} returned zero ${peopleNoun} in the latest run, so the roster is incomplete and lists nobody.`
                : `The latest run did not read the ${providerName} ${peopleNoun === "employees" ? "employee" : "people"} listing in full, so the roster lists nobody.`}
          </Text>
        ) : (
          <>
            <Facts placement="page" aria-label="Roster summary">
              <MetadataListItem label="People">{completeAssessment.totalPeople}</MetadataListItem>
              <MetadataListItem label="Active">{completeAssessment.active}</MetadataListItem>
              <MetadataListItem label="Left">{completeAssessment.leavers}</MetadataListItem>
              {fourthSummary && (
                <MetadataListItem label={fourthSummary.label}>{fourthSummary.value}</MetadataListItem>
              )}
              <MetadataListItem label="Missing fields">{completeAssessment.peopleWithMissingFields}</MetadataListItem>
            </Facts>
            {completeAssessment.people.length > 0 && (
              <RosterPeopleTable providerName={providerName} people={completeAssessment.people} />
            )}
          </>
        )}
      </Region>

      {roster && (
        <JoinersAndLeaversRegion
          providerName={providerName}
          asOf={roster.asOf}
          complete={roster.complete}
          connectionQueryKey={connectionQueryKey}
          joinersAndLeaversQueryKey={joinersAndLeaversQueryKey}
          loadJoinersAndLeavers={loadJoinersAndLeavers}
          onPeriodFailureChange={onPeriodFailureChange}
        />
      )}
    </>
  );
}
