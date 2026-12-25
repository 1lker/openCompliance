import { DifferenceGroups } from "../connectors/DifferenceGroups";
import { translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import type { components } from "../generated/schema";
import { InlineRow, MachineText, RegisterTable } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { ConnectorScreenDefinition } from "./definition";
import { guide } from "../ui/GuideLinks";
import { Identifier } from "../ui/Identifier";
import { Person as RosterPerson, type PersonRecord } from "../ui/Person";
import { Quiet, RunFigures, RunRegion } from "./parts";

type Connection = components["schemas"]["HibobConnection"];
type Person = components["schemas"]["HibobPersonResult"];

const RULE_ID = "hibob.roster-complete";
const INCOMPLETE_GUIDE = guide("connectors/hibob-setup", "when-the-result-is-insufficient-evidence");
const TOKEN_FILE = "OPEN_COMPLIANCE_HIBOB_TOKEN_FILE";

function personName(person: Person): string {
  return person.email?.trim() || (person.standing === "missing_email" ? person.personId : translate("connections.hibobNoEmail"));
}

/** The standings a person has to look at; everyone else is only counted. */
const NEEDS_ATTENTION: readonly Person["standing"][] = ["missing_email", "email_hidden", "status_unknown"];

const ORDER: Record<Person["standing"], number> = { missing_email: 0, email_hidden: 1, status_unknown: 2, complete: 3, not_started: 4, left: 5 };

function PeopleTable({ people, directory }: { people: readonly Person[]; directory: readonly PersonRecord[] }) {
  const { t } = useTranslation("workspace-admin");
  const standing = (person: Person) => <LifecycleText kind="hibob_roster" state={person.standing} />;
  const status = (person: Person) => (person.lifecycleStatus ? <MachineText>{person.lifecycleStatus}</MachineText> : <Quiet>{t("connections.notReported")}</Quiet>);
  const names = new Map(directory.map(({ id, displayName }) => [id, displayName]));
  const identity = (person: Person) => {
    const email = person.email?.trim();
    const displayName = names.get(person.personId)?.trim() || email || "";
    if (!displayName) return <Identifier value={person.personId} label={t("connections.hibobPersonId")} />;
    const detail = email || (person.standing === "status_unknown" ? t("connections.hibobNoEmail") : null);
    return (
      <RosterPerson
        person={{ id: person.personId, displayName }}
        secondary={detail !== displayName ? detail : undefined}
        showId
      />
    );
  };
  const columns: TableColumn<Person>[] = [
    {
      key: "personId", header: t("connections.hibobPerson"), width: proportional(1.6, { minWidth: 0 }),
      renderCell: identity,
    },
    { key: "status", header: t("connections.hibobStatus"), width: proportional(0.9, { minWidth: 0 }), renderCell: status },
  ];
  const narrowColumns: TableColumn<Person>[] = [{
    key: "personId", header: t("connections.hibobPerson"), width: proportional(1),
    renderCell: (person) => (
      <InlineRow justify="between" fill="start" wrap="nowrap">
        {identity(person)}
        {status(person)}
      </InlineRow>
    ),
  }];
  return (
    <DifferenceGroups name={t("connections.hibobPeople")} rows={people} groupKey={(person) => person.standing} label={standing}>
      {(group, labelledBy) => (
        <RegisterTable kind="log" aria-labelledby={labelledBy} data={group} idKey="personId" columns={columns} narrowColumns={narrowColumns} />
      )}
    </DifferenceGroups>
  );
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const { t } = useTranslation("workspace-admin");
  const assessment = run?.assessment ?? null;
  // People who are in order are counted in the figures; the table lists only the ones that need someone.
  const people = (assessment?.people ?? [])
    .filter((person) => NEEDS_ATTENTION.includes(person.standing))
    .sort((a, b) => ORDER[a.standing] - ORDER[b.standing] || personName(a).localeCompare(personName(b), "en") || a.personId.localeCompare(b.personId, "en"));
  const unread = assessment !== null && assessment.coverage === "unknown";
  // The confirmation decides nothing once a person who left was read.
  const needsConfirmation = !assessment?.left;
  return (
    <RunRegion
      provider="hibob"
      title={t("connections.hibobTitle")}
      ruleId={RULE_ID}
      hasRun={assessment !== null}
      disconnected={connection.disconnected}
      parameters={needsConfirmation ? [
        { label: t("connections.hibobNoOneLeft"), value: connection.parameters.noOneLeft ? t("connections.confirmed") : t("connections.notConfirmed") },
      ] : []}
    >
      {assessment && (unread ? (
        <Quiet>{assessment.reason.trim() || t("connections.hibobFailed")}</Quiet>
      ) : (
        <>
          <RunFigures
            label={t("connections.hibobLatest")}
            figures={[
              { label: t("connections.hibobComplete"), value: assessment.complete, of: assessment.inScope, bar: true, always: true },
              { label: t("connections.hibobMissingEmail"), value: assessment.missingEmail },
              { label: t("connections.hibobUndecided"), value: assessment.undecided },
              { label: t("connections.hibobNotStarted"), value: assessment.notStarted },
              { label: t("connections.hibobLeft"), value: assessment.left },
            ]}
          />
          {assessment.people.length === 0 ? <Quiet>{t("connections.hibobNoPeople")}</Quiet> : people.length > 0 ? <PeopleTable people={people} directory={run?.directoryPeople ?? []} /> : null}
        </>
      ))}
    </RunRegion>
  );
}

export const hibobScreen: ConnectorScreenDefinition<Connection> = {
  provider: "hibob",
  view: "hibob",
  path: "/api/connectors/hibob",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.hibobRule" }],
  targetId: (connection) => connection.scopeId,
  // The roster check records the service user ID. A newer check for another service user is unrelated.
  exactTarget: true,
  accountFacts: (connection) => [
    { label: translate("connections.hibobServiceUser"), value: connection.scopeId ? <MachineText>{connection.scopeId}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.hibobSetup"); },
    get connectedDescription() { return translate("connections.hibobAccess"); },
    get refusedAdvice() { return translate("connections.hibobRefused"); },
  },
  get consequence() { return translate("connections.hibobRequired"); },
  runResult: (run, ruleId) => {
    if (ruleId !== RULE_ID) return null;
    const { assessment } = run;
    return {
      outcome: assessment.outcome,
      coverage: assessment.coverage,
      coverageReasons: assessment.coverageReasons,
      missingParameters: [],
      checkId: run.checkId,
      summary: null,
      // Someone without a work email has no other label than HiBob's number, so the row counts them instead.
      finding: assessment.missingEmail > 0
        ? translate("connections.hibobWithoutEmail", { count: assessment.missingEmail }) : undefined,
    };
  },
  failures: {
    secret_unreadable: {
      get title() { return translate("connections.tailscaleSecretUnreadable"); },
      get description() { return translate("connections.hibobSecretHint"); },
    },
    token_refused: {
      get title() { return translate("connections.hibobDenied"); },
      get description() { return translate("connections.hibobDeniedHint"); },
    },
    unavailable: {
      get title() { return translate("connections.hibobOffline"); },
      get description() { return translate("connections.hibobOfflineHint"); },
    },
  },
  advisory: (connection) => {
    const assessment = connection.latestRun?.assessment;
    if (!assessment) return null;
    // With a gap in what was read no people list exists, and the gap has a notice of its own.
    if (assessment.noLongerShown > 0 && (assessment.leaversUnconfirmed || assessment.hiddenFields.length === 0)) {
      return {
        title: translate("connections.hibobNoLongerShown"),
        description: translate(assessment.leaversUnconfirmed ? "connections.hibobNoLongerShownHint" : "connections.hibobStatusOpenHint"),
        guide: { label: translate("connections.hibobHowToFix"), href: INCOMPLETE_GUIDE.site },
      };
    }
    return assessment.leaversUnconfirmed ? {
      title: translate("connections.hibobNoLeavers"),
      description: translate("connections.hibobNoLeaversHint"),
      guide: { label: translate("connections.hibobHowToFix"), href: INCOMPLETE_GUIDE.site },
    } : null;
  },
  secretSetting: TOKEN_FILE,
  parameterNames: {
    get noOneLeft() { return translate("connections.hibobNoOneLeft"); },
    get no_one_left() { return translate("connections.hibobNoOneLeft"); },
  },
  // The roster check decides without this setting unless no one who left was read, and its reason says so then.
  unsetParameterAdvice: "",
  Details,
};
