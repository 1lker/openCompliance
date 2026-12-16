import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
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
import { ActionLink } from "../ui/layout/ActionLink";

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
  if (item.knowbe4Status?.toLowerCase() === "archived") return connectorText("providers.knowbe4.archivedKnowBe4User");
  if (item.knowbe4UserId !== null) return connectorText("providers.knowbe4.activeKnowBe4User");
  return connectorText("providers.knowbe4.noMatchingKnowBe4User");
}

function PeopleTable({ people }: { people: readonly Knowbe4PersonResult[] }) {
  const { t } = useTranslation("evidence-connectors");
  const personCell = (item: Knowbe4PersonResult) => {
    const idSubtext = item.workEmail?.trim() ? null : t("providers.knowbe4.missingWorkEmail");
    return (
      <TightStack>
        <PersonIdentity workEmail={item.workEmail} fallbackId={item.rosterPersonId} />
        <InlineFacts
          items={[
            item.department?.trim() || null,
            idSubtext,
            item.startDate ? <>{t("providers.knowbe4.started")} <DateText value={item.startDate} /></> : null,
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
          <Text type="supporting" color="secondary">{t("providers.knowbe4.knowbe4", { v0: item.knowbe4Status })}</Text>
        )}
      </TightStack>
    );
  };

  const completedCell = (item: Knowbe4PersonResult) => (
    item.latestCompletionAt
      ? <DateText value={item.latestCompletionAt} withTime />
      : <Text color="secondary">{t("providers.knowbe4.notCompleted")}</Text>
  );

  const standingCell = (item: Knowbe4PersonResult) => (
    <LifecycleText kind="knowbe4_person" state={item.standing} />
  );

  const narrowColumns: TableColumn<Knowbe4PersonResult>[] = [{
    key: "person",
    header: t("providers.common.person"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <PersonIdentity workEmail={item.workEmail} fallbackId={item.rosterPersonId} />
        <InlineFacts
          items={[
            item.department?.trim() || null,
            trainingSummary(item),
            item.latestCompletionAt ? <>{t("providers.knowbe4.completed")} <DateText value={item.latestCompletionAt} withTime /></> : null,
          ]}
        />
        {standingCell(item)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<Knowbe4PersonResult>[] = [
    { key: "person", header: t("providers.common.person"), width: proportional(1.5, { minWidth: 0 }), renderCell: personCell },
    { key: "training", header: t("providers.knowbe4.training"), width: proportional(1.4, { minWidth: 0 }), renderCell: trainingCell },
    { key: "completed", header: t("providers.knowbe4.latestCompletion"), width: proportional(1.1, { minWidth: 0 }), renderCell: completedCell },
    { key: "standing", header: t("providers.common.standing"), width: proportional(1.1, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.knowbe4.knowbe4PeopleAndTrainingEnrolments")}
      data={people}
      idKey="rosterPersonId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function UnmatchedRosterPeopleTable({ people }: { people: readonly Knowbe4UnmatchedRosterPerson[] }) {
  const { t } = useTranslation("evidence-connectors");
  const narrowColumns: TableColumn<Knowbe4UnmatchedRosterPerson>[] = [{
    key: "person",
    header: t("providers.knowbe4.hrRosterPerson"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <PersonIdentity workEmail={item.workEmail} fallbackId={item.rosterPersonId} />
        <InlineFacts
          items={[
            item.department?.trim() || null,
            item.startDate ? <>{t("providers.knowbe4.started")} <DateText value={item.startDate} /></> : t("providers.knowbe4.startDateNotReported"),
            item.archivedKnowbe4UserId !== null ? t("providers.knowbe4.archivedKnowBe4UserFound") : null,
          ]}
        />
        <LifecycleText kind="knowbe4_person" state={item.standing} />
      </TightStack>
    ),
  }];

  const columns: TableColumn<Knowbe4UnmatchedRosterPerson>[] = [
    {
      key: "person",
      header: t("providers.knowbe4.hrRosterPerson"),
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (item) => (
        <TightStack>
          <PersonIdentity workEmail={item.workEmail} fallbackId={item.rosterPersonId} />
          <InlineFacts
            items={[
              item.department?.trim() || null,
              item.archivedKnowbe4UserId !== null ? t("providers.knowbe4.archivedKnowBe4UserOnly") : null,
            ]}
          />
        </TightStack>
      ),
    },
    {
      key: "startDate",
      header: t("providers.common.startDate"),
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (item) => (
        item.startDate ? <DateText value={item.startDate} /> : <Text color="secondary">{t("providers.common.notReported")}</Text>
      ),
    },
    {
      key: "standing",
      header: t("providers.common.standing"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => <LifecycleText kind="knowbe4_person" state={item.standing} />,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.knowbe4.unmatchedHRRosterPeople")}
      data={people}
      idKey="rosterPersonId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function UnmatchedKnowBe4UsersTable({ users }: { users: readonly Knowbe4UnmatchedUser[] }) {
  const { t } = useTranslation("evidence-connectors");
  const hrStatusCell = (user: Knowbe4UnmatchedUser) => (
    user.hrRosterStatus
      ? <LifecycleText kind="hr_person" state={user.hrRosterStatus} />
      : <Text color="secondary">{t("providers.knowbe4.notOnHRRoster")}</Text>
  );

  const narrowColumns: TableColumn<Knowbe4UnmatchedUser>[] = [{
    key: "user",
    header: t("providers.knowbe4.knowbe4User"),
    width: proportional(1),
    renderCell: (user) => {
      const email = user.email?.trim();
      return (
        <TightStack>
          {email
            ? <Text weight="semibold"><BreakAtSeparators value={email} /></Text>
            : <MachineText>{t("providers.knowbe4.user2", { v0: user.userId })}</MachineText>}
          <InlineFacts items={[user.department?.trim() || null, user.status || t("providers.knowbe4.statusUnknown")]} />
          {hrStatusCell(user)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<Knowbe4UnmatchedUser>[] = [
    {
      key: "user",
      header: t("providers.knowbe4.knowbe4User"),
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (user) => {
        const email = user.email?.trim();
        return (
          <TightStack>
            {email
              ? <Text weight="semibold"><BreakAtSeparators value={email} /></Text>
              : <MachineText>{t("providers.knowbe4.user2", { v0: user.userId })}</MachineText>}
            {user.department?.trim() && <Text type="supporting" color="secondary">{user.department.trim()}</Text>}
          </TightStack>
        );
      },
    },
    {
      key: "status",
      header: t("providers.knowbe4.knowbe4Status"),
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (user) => (
        user.status ? <Text>{user.status}</Text> : <Text color="secondary">{t("providers.common.notReported")}</Text>
      ),
    },
    {
      key: "hrStatus",
      header: t("providers.knowbe4.hrRosterStatus"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: hrStatusCell,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.knowbe4.unmatchedKnowBe4Users")}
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
  const { t } = useTranslation("evidence-connectors");
  const { parameters, latestRun: run } = connection;
  const completedAssessment = run && run.failure === null && hasCompleteCollection(run.assessment)
    ? run.assessment
    : null;
  const people = completedAssessment ? completedAssessment.people : [];
  const unmatchedRosterPeople = completedAssessment ? completedAssessment.unmatchedRosterPeople : [];
  const unmatchedKnowbe4Users = completedAssessment ? completedAssessment.unmatchedKnowbe4Users : [];

  return (
    <Region
      title={t("providers.knowbe4.peopleEnrolments")}
      description={t("providers.knowbe4.activePeopleFromTheWorkspaceSLatestHR")}
      actions={
        <ActionLink href={testRecordHref(TRAINING_COMPLETION_RULE_ID, "settings")} label={t("providers.common.testSettings2")} />
      }
    >
      <Facts placement="page" aria-label={t("providers.knowbe4.trainingCompletionSettings")}>
        <MetadataListItem label={t("providers.knowbe4.trainingWindow")}>{formatDays(parameters.trainingWindowDays)}</MetadataListItem>
        <MetadataListItem label={t("providers.knowbe4.onboardingGrace")}>{formatDays(parameters.onboardingGraceDays)}</MetadataListItem>
        <MetadataListItem label={t("providers.knowbe4.excludedWorkEmails")}>
          <BreakAtSeparators value={formatExcludedEmails(parameters.excludedEmails)} />
        </MetadataListItem>
        {completedAssessment && (
          <MetadataListItem label={t("providers.knowbe4.completed")}>
            {t("providers.common.of2", { v0: formatCount(completedAssessment.completed), v1: formatCount(completedAssessment.inScope) })}
          </MetadataListItem>
        )}
        {completedAssessment && (
          <MetadataListItem label={t("providers.knowbe4.withinOnboardingGrace")}>
            {String(completedAssessment.withinOnboardingGrace)}
          </MetadataListItem>
        )}
      </Facts>

      {!completedAssessment ? (
        <Text color="secondary">{notEvaluatedReason(connection, runLabel)}</Text>
      ) : people.length > 0 ? (
        <PeopleTable people={people} />
      ) : (
        <Text color="secondary">{t("providers.knowbe4.noActiveHRRosterPeopleInScopeIn")}</Text>
      )}

      {unmatchedRosterPeople.length > 0 && (
        <Region
          level={3}
          title={t("providers.knowbe4.unmatchedHRRosterPeople")}
          meta={t("providers.common.people2", { count: unmatchedRosterPeople.length, amount: formatCount(unmatchedRosterPeople.length) })}
          description={t("providers.knowbe4.activeNonExcludedHRRosterPeopleWhoDid")}
        >
          <UnmatchedRosterPeopleTable people={unmatchedRosterPeople} />
        </Region>
      )}

      {unmatchedKnowbe4Users.length > 0 && (
        <Region
          level={3}
          title={t("providers.knowbe4.unmatchedKnowBe4Users")}
          meta={t("providers.knowbe4.users", { count: unmatchedKnowbe4Users.length, amount: formatCount(unmatchedKnowbe4Users.length) })}
          description={t("providers.knowbe4.activeKnowBe4UsersWhoseEmailAddressesAndAliases")}
        >
          <UnmatchedKnowBe4UsersTable users={unmatchedKnowbe4Users} />
        </Region>
      )}
    </Region>
  );
}
