import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testRecordHref } from "../test-catalog/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  formatDays,
  formatExcludedEmails,
  notEvaluatedReason,
} from "./knowbe4Meta";
import {
  TRAINING_COMPLETION_RULE_ID,
  type Knowbe4Connection,
  type Knowbe4PersonResult,
  type Knowbe4UnmatchedRosterPerson,
  type Knowbe4UnmatchedUser,
} from "./transport";

function PersonIdentity({ workEmail, fallbackId }: { workEmail: string | null; fallbackId: string }) {
  const email = workEmail?.trim();
  if (email) {
    return <Text weight="semibold"><BreakAtSeparators value={email} /></Text>;
  }
  return <MachineText><BreakAtSeparators value={fallbackId} /></MachineText>;
}

function trainingSummary(item: Knowbe4PersonResult): string {
  const parts: string[] = [];
  if (item.moduleName?.trim()) parts.push(item.moduleName.trim());
  if (item.campaignName?.trim()) parts.push(item.campaignName.trim());
  if (parts.length > 0) return parts.join(" · ");
  if (item.knowbe4Status?.toLowerCase() === "archived") return "Archived KnowBe4 user";
  if (item.knowbe4UserId !== null) return "Active KnowBe4 user";
  return "No matching KnowBe4 user";
}

function PeopleTable({ people }: { people: readonly Knowbe4PersonResult[] }) {
  const personCell = (item: Knowbe4PersonResult) => {
    const idSubtext = item.workEmail?.trim() ? null : "Missing work email";
    return (
      <TightStack>
        <PersonIdentity workEmail={item.workEmail} fallbackId={item.rosterPersonId} />
        <InlineFacts
          items={[
            item.department?.trim() || null,
            idSubtext,
            item.startDate ? <>Started <DateText value={item.startDate} /></> : null,
          ]}
        />
      </TightStack>
    );
  };

  const trainingCell = (item: Knowbe4PersonResult) => {
    const hasEnrolmentSummary = Boolean(item.moduleName?.trim() || item.campaignName?.trim());
    const summaryStatesUserStatus = !hasEnrolmentSummary
      && (item.knowbe4Status?.toLowerCase() === "archived" || item.knowbe4UserId !== null);
    return (
      <TightStack>
        <Text color={hasEnrolmentSummary ? undefined : "secondary"}>
          {trainingSummary(item)}
        </Text>
        {item.knowbe4Status && !summaryStatesUserStatus && (
          <Text type="supporting" color="secondary">{`KnowBe4: ${item.knowbe4Status}`}</Text>
        )}
      </TightStack>
    );
  };

  const completedCell = (item: Knowbe4PersonResult) => (
    item.latestCompletionAt
      ? <DateText value={item.latestCompletionAt} withTime />
      : <Text color="secondary">Not completed</Text>
  );

  const standingCell = (item: Knowbe4PersonResult) => (
    <LifecycleText kind="knowbe4_person" state={item.standing} />
  );

  const narrowColumns: TableColumn<Knowbe4PersonResult>[] = [{
    key: "person",
    header: "Person",
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <PersonIdentity workEmail={item.workEmail} fallbackId={item.rosterPersonId} />
        <InlineFacts
          items={[
            item.department?.trim() || null,
            trainingSummary(item),
            item.latestCompletionAt ? <>Completed <DateText value={item.latestCompletionAt} withTime /></> : null,
          ]}
        />
        {standingCell(item)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<Knowbe4PersonResult>[] = [
    { key: "person", header: "Person", width: proportional(1.5, { minWidth: 0 }), renderCell: personCell },
    { key: "training", header: "Training", width: proportional(1.4, { minWidth: 0 }), renderCell: trainingCell },
    { key: "completed", header: "Latest completion", width: proportional(1.1, { minWidth: 0 }), renderCell: completedCell },
    { key: "standing", header: "Standing", width: proportional(1.1, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="KnowBe4 people and training enrolments"
      data={people}
      idKey="rosterPersonId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function UnmatchedRosterPeopleTable({ people }: { people: readonly Knowbe4UnmatchedRosterPerson[] }) {
  const narrowColumns: TableColumn<Knowbe4UnmatchedRosterPerson>[] = [{
    key: "person",
    header: "HR roster person",
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <PersonIdentity workEmail={item.workEmail} fallbackId={item.rosterPersonId} />
        <InlineFacts
          items={[
            item.department?.trim() || null,
            item.startDate ? <>Started <DateText value={item.startDate} /></> : "Start date not reported",
            item.archivedKnowbe4UserId !== null ? "Archived KnowBe4 user found" : null,
          ]}
        />
        <LifecycleText kind="knowbe4_person" state={item.standing} />
      </TightStack>
    ),
  }];

  const columns: TableColumn<Knowbe4UnmatchedRosterPerson>[] = [
    {
      key: "person",
      header: "HR roster person",
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (item) => (
        <TightStack>
          <PersonIdentity workEmail={item.workEmail} fallbackId={item.rosterPersonId} />
          <InlineFacts
            items={[
              item.department?.trim() || null,
              item.archivedKnowbe4UserId !== null ? "Archived KnowBe4 user only" : null,
            ]}
          />
        </TightStack>
      ),
    },
    {
      key: "startDate",
      header: "Start date",
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (item) => (
        item.startDate ? <DateText value={item.startDate} /> : <Text color="secondary">Not reported</Text>
      ),
    },
    {
      key: "standing",
      header: "Standing",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => <LifecycleText kind="knowbe4_person" state={item.standing} />,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Unmatched HR roster people"
      data={people}
      idKey="rosterPersonId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function UnmatchedKnowBe4UsersTable({ users }: { users: readonly Knowbe4UnmatchedUser[] }) {
  const hrStatusCell = (user: Knowbe4UnmatchedUser) => (
    user.hrRosterStatus
      ? <LifecycleText kind="hr_person" state={user.hrRosterStatus} />
      : <Text color="secondary">Not on HR roster</Text>
  );

  const narrowColumns: TableColumn<Knowbe4UnmatchedUser>[] = [{
    key: "user",
    header: "KnowBe4 user",
    width: proportional(1),
    renderCell: (user) => {
      const email = user.email?.trim();
      return (
        <TightStack>
          {email
            ? <Text weight="semibold"><BreakAtSeparators value={email} /></Text>
            : <MachineText>{`User ${user.userId}`}</MachineText>}
          <InlineFacts items={[user.department?.trim() || null, user.status || "Status unknown"]} />
          {hrStatusCell(user)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<Knowbe4UnmatchedUser>[] = [
    {
      key: "user",
      header: "KnowBe4 user",
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (user) => {
        const email = user.email?.trim();
        return (
          <TightStack>
            {email
              ? <Text weight="semibold"><BreakAtSeparators value={email} /></Text>
              : <MachineText>{`User ${user.userId}`}</MachineText>}
            {user.department?.trim() && <Text type="supporting" color="secondary">{user.department.trim()}</Text>}
          </TightStack>
        );
      },
    },
    {
      key: "status",
      header: "KnowBe4 status",
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (user) => (
        user.status ? <Text>{user.status}</Text> : <Text color="secondary">Not reported</Text>
      ),
    },
    {
      key: "hrStatus",
      header: "HR roster status",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: hrStatusCell,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Unmatched KnowBe4 users"
      data={users}
      idKey="userId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Resolved training completion settings, active HR roster matching results against KnowBe4
 * enrolments, and any unmatched HR roster people or unmatched active KnowBe4 users.
 */
export default function KnowBe4PeopleRegion({
  connection,
  runLabel,
}: {
  connection: Knowbe4Connection;
  runLabel: string;
}) {
  const { parameters, latestRun: run } = connection;
  const completedAssessment = run && run.failure === null && hasCompleteCollection(run.assessment)
    ? run.assessment
    : null;
  const people = completedAssessment ? completedAssessment.people : [];
  const unmatchedRosterPeople = completedAssessment ? completedAssessment.unmatchedRosterPeople : [];
  const unmatchedKnowbe4Users = completedAssessment ? completedAssessment.unmatchedKnowbe4Users : [];

  return (
    <Region
      title="People & enrolments"
      description="Active people from the workspace's latest HR roster matched by work email against active KnowBe4 users and non-cancelled training enrolments."
      actions={
        <Link href={testRecordHref(TRAINING_COMPLETION_RULE_ID, "settings")} hasUnderline>
          Test settings
        </Link>
      }
    >
      <Facts placement="page" aria-label="Training completion settings">
        <MetadataListItem label="Training window">{formatDays(parameters.trainingWindowDays)}</MetadataListItem>
        <MetadataListItem label="Onboarding grace">{formatDays(parameters.onboardingGraceDays)}</MetadataListItem>
        <MetadataListItem label="Excluded work emails">
          <BreakAtSeparators value={formatExcludedEmails(parameters.excludedEmails)} />
        </MetadataListItem>
        {completedAssessment && (
          <MetadataListItem label="Completed">
            {`${completedAssessment.completed} of ${completedAssessment.inScope}`}
          </MetadataListItem>
        )}
        {completedAssessment && (
          <MetadataListItem label="Within onboarding grace">
            {String(completedAssessment.withinOnboardingGrace)}
          </MetadataListItem>
        )}
      </Facts>

      {!completedAssessment ? (
        <Text color="secondary">{notEvaluatedReason(connection, runLabel)}</Text>
      ) : people.length > 0 ? (
        <PeopleTable people={people} />
      ) : (
        <Text color="secondary">No active HR roster people in scope in the latest run.</Text>
      )}

      {unmatchedRosterPeople.length > 0 && (
        <Region
          level={3}
          title="Unmatched HR roster people"
          meta={unmatchedRosterPeople.length === 1 ? "1 person" : `${unmatchedRosterPeople.length} people`}
          description="Active non-excluded HR roster people who did not match an active KnowBe4 user or training enrolment."
        >
          <UnmatchedRosterPeopleTable people={unmatchedRosterPeople} />
        </Region>
      )}

      {unmatchedKnowbe4Users.length > 0 && (
        <Region
          level={3}
          title="Unmatched KnowBe4 users"
          meta={unmatchedKnowbe4Users.length === 1 ? "1 user" : `${unmatchedKnowbe4Users.length} users`}
          description="Active KnowBe4 users whose email addresses and aliases did not match an active HR roster person."
        >
          <UnmatchedKnowBe4UsersTable users={unmatchedKnowbe4Users} />
        </Region>
      )}
    </Region>
  );
}
