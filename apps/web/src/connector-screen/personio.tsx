import { DifferenceGroups } from "../connectors/DifferenceGroups";
import { translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import type { components } from "../generated/schema";
import { InlineRow, MachineText, RegisterTable } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { ConnectorScreenDefinition } from "./definition";
import { Person as RosterPerson, type PersonRecord } from "../ui/Person";
import { Quiet, RunFigures, RunRegion } from "./parts";

type Connection = components["schemas"]["PersonioConnection"];
type Person = components["schemas"]["PersonioPersonResult"];

const RULE_ID = "personio.roster-complete";
const SECRET_FILE = "OPEN_COMPLIANCE_PERSONIO_CLIENT_SECRET_FILE";

function personName(person: Person): string {
  return person.email?.trim() || (person.standing === "missing_email" ? person.personId : translate("connections.personioNoEmail"));
}

const ORDER: Record<Person["standing"], number> = { missing_email: 0, status_unknown: 1, complete: 2, out_of_scope: 3 };

function PeopleTable({ people, directory }: { people: readonly Person[]; directory: readonly PersonRecord[] }) {
  const { t } = useTranslation("workspace-admin");
  const standing = (person: Person) => <LifecycleText kind="personio_roster" state={person.standing} />;
  const status = (person: Person) => (person.status ? <MachineText>{person.status}</MachineText> : <Quiet>{t("connections.notReported")}</Quiet>);
  const names = new Map(directory.map(({ id, displayName }) => [id, displayName]));
  const identity = (person: Person) => {
    const email = person.email?.trim();
    const displayName = names.get(person.personId)?.trim() || email || "";
    const detail = email || (person.standing === "status_unknown" ? t("connections.personioNoEmail") : null);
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
      key: "personId", header: t("connections.personioPerson"), width: proportional(1.6, { minWidth: 0 }),
      renderCell: identity,
    },
    { key: "status", header: t("connections.personioStatus"), width: proportional(0.9, { minWidth: 0 }), renderCell: status },
  ];
  const narrowColumns: TableColumn<Person>[] = [{
    key: "personId", header: t("connections.personioPerson"), width: proportional(1),
    renderCell: (person) => (
      <InlineRow justify="between" fill="start" wrap="nowrap">
        {identity(person)}
        {status(person)}
      </InlineRow>
    ),
  }];
  return (
    <DifferenceGroups name={t("connections.personioPeople")} rows={people} groupKey={(person) => person.standing} label={standing}>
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
    .filter((person) => person.standing === "missing_email" || person.standing === "status_unknown")
    .sort((a, b) => ORDER[a.standing] - ORDER[b.standing] || personName(a).localeCompare(personName(b), "en") || a.personId.localeCompare(b.personId, "en"));
  const unread = assessment !== null && assessment.coverage === "unknown";
  return (
    <RunRegion
      provider="personio"
      title={t("connections.personioTitle")}
      ruleId={RULE_ID}
      hasRun={assessment !== null}
      disconnected={connection.disconnected}
      parameters={[]}
    >
      {assessment && (unread ? (
        <Quiet>{assessment.reason.trim() || t("connections.personioFailed")}</Quiet>
      ) : (
        <>
          <RunFigures
            label={t("connections.personioLatest")}
            figures={[
              { label: t("connections.personioComplete"), value: assessment.complete, of: assessment.inScope, bar: true, always: true },
              { label: t("connections.personioMissingEmail"), value: assessment.missingEmail },
              { label: t("connections.personioUndecided"), value: assessment.undecided },
              { label: t("connections.personioInactive"), value: assessment.inactive },
            ]}
          />
          {assessment.people.length === 0 ? <Quiet>{t("connections.personioNoPeople")}</Quiet> : people.length > 0 ? <PeopleTable people={people} directory={run?.directoryPeople ?? []} /> : null}
        </>
      ))}
    </RunRegion>
  );
}

export const personioScreen: ConnectorScreenDefinition<Connection> = {
  provider: "personio",
  view: "personio",
  path: "/api/connectors/personio",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.personioRule" }],
  targetId: (connection) => connection.scopeId,
  // The roster check records the credential scope ID. A newer check for another account is unrelated.
  exactTarget: true,
  accountFacts: (connection) => [
    { label: translate("connections.personioClient"), value: connection.scopeId ? <MachineText>{connection.scopeId}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.personioSetup"); },
    get connectedDescription() { return translate("connections.personioAccess"); },
    get refusedAdvice() { return translate("connections.personioRefused"); },
  },
  get consequence() { return translate("connections.personioRequired"); },
  runResult: (run, ruleId) => {
    if (ruleId !== RULE_ID) return null;
    const { assessment } = run;
    return {
      outcome: assessment.outcome,
      coverage: assessment.coverage,
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      checkId: run.checkId,
      summary: null,
    };
  },
  failures: {
    secret_unreadable: {
      get title() { return translate("connections.tailscaleSecretUnreadable"); },
      get description() { return translate("connections.personioSecretHint"); },
    },
    token_refused: {
      get title() { return translate("connections.personioDenied"); },
      get description() { return translate("connections.personioDeniedHint"); },
    },
    unavailable: {
      get title() { return translate("connections.personioOffline"); },
      get description() { return translate("connections.personioOfflineHint"); },
    },
  },
  secretSetting: SECRET_FILE,
  parameterNames: {},
  unsetParameterAdvice: "",
  Details,
};
