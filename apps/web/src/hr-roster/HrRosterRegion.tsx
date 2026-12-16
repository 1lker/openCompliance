import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { formatCount } from "../ui/format";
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
import { PeopleStatus } from "../people-register/PeopleStatus";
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
  get status() { return translate("hrRosterRegion.missingStatus"); },
  get start_date() { return translate("hrRosterRegion.missingStart"); },
  get work_email() { return translate("hrRosterRegion.workEmail"); },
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
    parts.push(translate("hrRosterRegion.unknownStatus", { status: sourceStatus }));
  }
  if (missingLabels.length > 0) {
    parts.push(translate("hrRosterRegion.missing", { fields: missingLabels.join(", ") }));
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
  const { t } = useTranslation("people");
  const personCell = (person: HrPersonResult) => (
    <Text weight="semibold">{personDisplayName(person)}</Text>
  );

  const statusCell = (person: HrPersonResult) => (
    <PeopleStatus kind="hr_person" state={person.status} />
  );

  const startDateCell = (person: HrPersonResult) => (
    person.startDate ? <DateText value={person.startDate} /> : <Text color="secondary">{t("hrRosterRegion.notRecorded")}</Text>
  );

  const endDateCell = (person: HrPersonResult) => (
    person.endDate
      ? <DateText value={person.endDate} />
      : person.status === "leaver"
        ? <Text color="secondary">{t("hrRosterRegion.notRecorded")}</Text>
        : <Text color="secondary">—</Text>
  );

  const missingCell = (person: HrPersonResult) => {
    const missing = missingSummary(person);
    return missing ? <Text>{missing}</Text> : <Text color="secondary">{t("hrRosterRegion.none")}</Text>;
  };

  const narrowColumns: TableColumn<HrPersonResult>[] = [{
    key: "person",
    header: t("hrRosterRegion.person"),
    width: proportional(1),
    renderCell: (person) => {
      const missing = missingSummary(person);
      return (
        <TightStack>
          <Text weight="semibold">{personDisplayName(person)}</Text>
          <InlineFacts
            items={[
              person.startDate ? <>{t("hrRosterRegion.started")} <DateText value={person.startDate} /></> : t("hrRosterRegion.noStartDate"),
              person.endDate ? <>{t("hrRosterRegion.ended")} <DateText value={person.endDate} /></> : null,
              missing,
            ]}
          />
          {statusCell(person)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<HrPersonResult>[] = [
    { key: "person", header: t("hrRosterRegion.person"), width: proportional(1.7, { minWidth: 0 }), renderCell: personCell },
    { key: "status", header: t("hrRosterRegion.status"), width: proportional(0.9, { minWidth: 0 }), renderCell: statusCell },
    { key: "startDate", header: t("hrRosterRegion.startDate"), width: proportional(0.9, { minWidth: 0 }), renderCell: startDateCell },
    { key: "endDate", header: t("hrRosterRegion.endDate"), width: proportional(0.9, { minWidth: 0 }), renderCell: endDateCell },
    { key: "missingFields", header: t("hrRosterRegion.missingFields"), width: proportional(1.2, { minWidth: 0 }), renderCell: missingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("hrRosterRegion.providerRoster", { provider: providerName })}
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
  const { t } = useTranslation("people");
  const day = (person: HrPerson) => {
    const value = dateOf(person);
    return value ? <DateText value={value} /> : <Text color="secondary">{t("hrRosterRegion.notRecorded")}</Text>;
  };
  const role = (person: HrPerson) => [person.title, person.department].filter(Boolean).join(", ") || t("hrRosterRegion.notRecorded");
  const status = (person: HrPerson) => <PeopleStatus kind="hr_person" state={person.status} />;

  const narrowColumns: TableColumn<HrPerson>[] = [{
    key: "id",
    header: t("hrRosterRegion.person"),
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
    { key: "id", header: t("hrRosterRegion.person"), width: proportional(1.8, { minWidth: 0 }), renderCell: (person) => <Text weight="semibold">{personDisplayName(person)}</Text> },
    { key: "date", header: dateHeader, width: proportional(1, { minWidth: 0 }), renderCell: day },
    { key: "title", header: t("hrRosterRegion.role"), width: proportional(1.2, { minWidth: 0 }), renderCell: role },
    { key: "status", header: t("hrRosterRegion.status"), width: proportional(0.9, { minWidth: 0 }), renderCell: status },
  ];

  if (people.length === 0) return <Text color="secondary">{t("hrRosterRegion.nobodyInThisPeriod")}</Text>;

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
  const { t } = useTranslation("people");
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
    result = <Text color="secondary">{t("hrRosterRegion.theLatestRosterWasNotReadIn")}</Text>;
  } else if (showTables && query.data) {
    result = (
      <ContentStack>
        <TightStack>
          <Heading level={3}>{t("hrRosterRegion.joiners")}</Heading>
          <PeriodPeopleTable label={t("hrRosterRegion.joiners")} people={query.data.joiners} dateOf={(person) => person.startDate} dateHeader={t("hrRosterRegion.startDate")} />
        </TightStack>
        <TightStack>
          <Heading level={3}>{t("hrRosterRegion.leavers")}</Heading>
          <PeriodPeopleTable label={t("hrRosterRegion.leavers")} people={query.data.leavers} dateOf={(person) => person.endDate} dateHeader={t("hrRosterRegion.endDate")} />
        </TightStack>
      </ContentStack>
    );
  }

  return (
    <Region
      title={t("hrRosterRegion.joinersAndLeavers")}
      meta={regionLoadedAt ? <>{t("hrRosterRegion.loaded")} <DateText value={regionLoadedAt} withTime /></> : undefined}
      description={t("hrRosterRegion.period", { provider: providerName })}
    >
      <ContentStack>
        <form noValidate onSubmit={submit} aria-label={t("hrRosterRegion.joinersAndLeaversPeriod")}>
          <FilterBar>
            <DateField label={t("hrRosterRegion.from")} utcSuffix={false} value={from} onChange={setFrom} isDisabled={!complete} />
            <DateField
              label={t("hrRosterRegion.to")}
              utcSuffix={false}
              value={to}
              onChange={setTo}
              isDisabled={!complete}
              status={complete && toBeforeFrom ? { type: "error", message: t("hrRosterRegion.theLastDayMustBeOnOr") } : undefined}
            />
            <Button
              type="submit"
              label={t("hrRosterRegion.show")}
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
  const { t } = useTranslation("people");
  const noun = t(peopleNoun === "employees" ? "hrRosterRegion.employees" : "hrRosterRegion.peopleNoun");
  const assessment = run && run.failure === null ? run.assessment : null;
  const completeAssessment = assessment && assessment.rosterComplete ? assessment : null;

  const fourthSummary = completeAssessment
    ? completeAssessment.notStarted > 0 && completeAssessment.other > 0
      ? {
        label: t("hrRosterRegion.notStartedOther"),
        value: t("hrRosterRegion.otherCounts", { pending: inlineCount(completeAssessment.notStarted), other: inlineCount(completeAssessment.other) }),
      }
      : completeAssessment.other > 0
        ? { label: t("hrRosterRegion.otherStatus"), value: formatCount(completeAssessment.other) }
        : { label: t("hrRosterRegion.notStarted"), value: formatCount(completeAssessment.notStarted) }
    : null;

  return (
    <>
      <Region
        title={t("hrRosterRegion.peopleRoster")}
        meta={roster ? <>{t("hrRosterRegion.read")} <DateText value={roster.asOf} withTime /></> : undefined}
        description={rosterDescription}
      >
        {!run ? (
          <Text color="secondary">{t("hrRosterRegion.firstRead", { run: runLabel, provider: providerName, noun })}</Text>
        ) : !completeAssessment ? (
          <Text color="secondary">
            {run.failure !== null
              ? t("hrRosterRegion.failedRead", { noun, provider: providerName })
              : assessment?.coverage === "complete" && assessment.totalPeople === 0
                ? t("hrRosterRegion.emptyRead", { provider: providerName, noun })
                : t("hrRosterRegion.partialRead", { provider: providerName, noun: peopleNoun === "employees" ? t("hrRosterRegion.employee") : t("hrRosterRegion.peopleNoun") })}
          </Text>
        ) : (
          <>
            <Facts placement="page" aria-label={t("hrRosterRegion.rosterSummary")}>
              <MetadataListItem label={t("hrRosterRegion.people")}>{formatCount(completeAssessment.totalPeople)}</MetadataListItem>
              <MetadataListItem label={t("hrRosterRegion.active")}>{formatCount(completeAssessment.active)}</MetadataListItem>
              <MetadataListItem label={t("hrRosterRegion.left")}>{formatCount(completeAssessment.leavers)}</MetadataListItem>
              {fourthSummary && (
                <MetadataListItem label={fourthSummary.label}>{fourthSummary.value}</MetadataListItem>
              )}
              <MetadataListItem label={t("hrRosterRegion.missingFields")}>{formatCount(completeAssessment.peopleWithMissingFields)}</MetadataListItem>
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
