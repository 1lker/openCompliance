import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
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
import { bamboohrConnectionKeys } from "./queries";
import {
  loadBamboohrJoinersAndLeavers,
  type BamboohrConnection,
  type BamboohrMissingField,
  type BamboohrPersonResult,
  type HrPerson,
} from "./transport";

type Period = { from: string; to: string };

const MISSING_FIELD_LABELS: Record<BamboohrMissingField, string> = {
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

function missingSummary(person: BamboohrPersonResult): string | null {
  if (person.missingFields.length === 0) return null;
  const labels = person.missingFields.map((field) => {
    if (field === "status" && person.sourceStatus.trim() !== "") {
      return `unrecognized status (${person.sourceStatus})`;
    }
    return MISSING_FIELD_LABELS[field];
  });
  return `Missing ${labels.join(", ")}`;
}

function personDisplayName(person: { workEmail: string | null; id: string }): ReactNode {
  if (person.workEmail) return <BreakAtSeparators value={person.workEmail} />;
  return <MachineText as="span"><BreakAtSeparators value={person.id} /></MachineText>;
}

function RosterPeopleTable({ people }: { people: readonly BamboohrPersonResult[] }) {
  const personCell = (person: BamboohrPersonResult) => {
    const missing = missingSummary(person);
    return (
      <TightStack>
        <Text weight="semibold">{personDisplayName(person)}</Text>
        {missing && <Text type="supporting" color="secondary">{missing}</Text>}
      </TightStack>
    );
  };

  const statusCell = (person: BamboohrPersonResult) => (
    <LifecycleText kind="hr_person" state={person.status} />
  );

  const startDateCell = (person: BamboohrPersonResult) => (
    person.startDate ? <DateText value={person.startDate} /> : <Text color="secondary">Not recorded</Text>
  );

  const endDateCell = (person: BamboohrPersonResult) => (
    person.endDate
      ? <DateText value={person.endDate} />
      : person.status === "leaver"
        ? <Text color="secondary">Not recorded</Text>
        : <Text color="secondary">—</Text>
  );

  const missingCell = (person: BamboohrPersonResult) => {
    const missing = missingSummary(person);
    return missing ? <Text>{missing}</Text> : <Text color="secondary">None</Text>;
  };

  const narrowColumns: TableColumn<BamboohrPersonResult>[] = [{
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

  const columns: TableColumn<BamboohrPersonResult>[] = [
    { key: "person", header: "Person", width: proportional(1.7, { minWidth: 0 }), renderCell: personCell },
    { key: "status", header: "Status", width: proportional(0.9, { minWidth: 0 }), renderCell: statusCell },
    { key: "startDate", header: "Start date", width: proportional(0.9, { minWidth: 0 }), renderCell: startDateCell },
    { key: "endDate", header: "End date", width: proportional(0.9, { minWidth: 0 }), renderCell: endDateCell },
    { key: "missingFields", header: "Missing fields", width: proportional(1.2, { minWidth: 0 }), renderCell: missingCell },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label="BambooHR people roster"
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
      kind="records"
      aria-label={label}
      data={people}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function JoinersAndLeaversQuery({
  access,
  asOf,
  complete,
}: {
  access: WorkspaceAccess;
  asOf: string;
  complete: boolean;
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
    queryKey: bamboohrConnectionKeys.joinersAndLeavers(access, asOf, period?.from ?? "", period?.to ?? ""),
    queryFn: async ({ signal }) => {
      try {
        return await loadBamboohrJoinersAndLeavers(access, period!.from, period!.to, signal);
      } catch (error) {
        if (isRosterIncomplete(error)) {
          void queryClient.invalidateQueries({ queryKey: bamboohrConnectionKeys.connection(access), exact: true });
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
  if (!complete) {
    result = <Text color="secondary">The latest roster was not read in full, so joiners and leavers cannot be listed.</Text>;
  } else if (shown && isRosterIncomplete(query.error)) {
    result = (
      <Banner
        status="warning"
        role="status"
        title="The BambooHR roster is incomplete"
        description="The latest run did not read a complete non-empty roster, so joiners and leavers cannot be listed until a full run completes."
      />
    );
  } else if (shown && isInvalidPeriod(query.error)) {
    result = (
      <Banner
        status="error"
        role="alert"
        title="Invalid date range"
        description="Choose valid start and end dates where the last day is on or after the first."
      />
    );
  } else if (shown && query.isError) {
    result = (
      <Banner
        status="error"
        role="alert"
        title="Joiners and leavers could not be listed"
        endContent={<Button label="Retry" onClick={() => void query.refetch()} />}
      />
    );
  } else if (shown && query.data) {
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
    <ContentStack>
      <form noValidate onSubmit={submit} aria-label="Joiners and leavers period">
        <FilterBar>
          <DateField label="From" value={from} onChange={setFrom} isDisabled={!complete} />
          <DateField
            label="To"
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
  );
}

/**
 * The BambooHR people roster summary, evaluated employee records (missing fields first, then leavers and active),
 * and the period query for joiners and leavers.
 */
export default function BambooHRRosterRegion({
  access,
  connection,
  runLabel,
}: {
  access: WorkspaceAccess;
  connection: BamboohrConnection;
  runLabel: string;
}) {
  const { roster, latestRun: run } = connection;
  const assessment = run && run.failure === null ? run.assessment : null;
  const completeAssessment = assessment && assessment.rosterComplete ? assessment : null;

  return (
    <>
      <Region
        title="People roster"
        meta={roster ? <>Read <DateText value={roster.asOf} withTime /></> : undefined}
        description="Each person's status, hire and termination dates, work email, manager, department, and job title. No home email, birth date, address, SSN, or pay is read."
      >
        {!run ? (
          <Text color="secondary">{`No run has read the roster yet. Choose ${runLabel} to read BambooHR employees.`}</Text>
        ) : !completeAssessment ? (
          <Text color="secondary">
            {run.failure !== null
              ? "The latest run could not read employees from BambooHR, so no roster is recorded."
              : assessment?.coverage === "complete" && assessment.totalPeople === 0
                ? "BambooHR returned zero employees in the latest run, so the roster is incomplete and lists nobody."
                : "The latest run did not read the BambooHR employee listing in full, so the roster lists nobody."}
          </Text>
        ) : (
          <>
            <Facts placement="page" aria-label="Roster summary">
              <MetadataListItem label="People">{completeAssessment.totalPeople}</MetadataListItem>
              <MetadataListItem label="Active">{completeAssessment.active}</MetadataListItem>
              <MetadataListItem label="Left">{completeAssessment.leavers}</MetadataListItem>
              <MetadataListItem label={completeAssessment.other > 0 ? "Other status" : "Not started"}>
                {completeAssessment.other > 0 ? completeAssessment.other : completeAssessment.notStarted}
              </MetadataListItem>
              <MetadataListItem label="Missing fields">{completeAssessment.peopleWithMissingFields}</MetadataListItem>
            </Facts>
            {completeAssessment.people.length > 0 && (
              <RosterPeopleTable people={completeAssessment.people} />
            )}
          </>
        )}
      </Region>

      {roster && (
        <Region
          title="Joiners and leavers"
          description="People whose start or end date falls in a period, from the latest BambooHR roster. Both days are included."
        >
          <JoinersAndLeaversQuery access={access} asOf={roster.asOf} complete={roster.complete} />
        </Region>
      )}
    </>
  );
}
