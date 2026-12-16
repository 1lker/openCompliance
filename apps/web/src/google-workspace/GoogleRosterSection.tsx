import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, EmptyState, Region, RegisterTable, TightStack } from "../ui/layout";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import GoogleAccountName from "./GoogleAccountName";
import {
  DIFFERENCE_LABELS,
  ENTRY_STATE_LABELS,
  administratorRoles,
  differenceDescription,
} from "./roster";
import type { GoogleRosterDifferenceView, GoogleRosterEntry, GoogleWorkspaceStatus } from "./types";

/** The earlier exclusion a difference reopened: the note, the reason and when it was decided. */
function ReopenedExclusion({ difference, exclusion }: { difference: GoogleRosterDifferenceView; exclusion: GoogleRosterEntry }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  return (
    <TightStack>
      <LifecycleText kind="google_roster_difference" state={difference.cause === "roles_changed" ? "roles_changed" : "excluded_earlier"} />
      <Text as="span" type="supporting" color="secondary">
        {tProvider("providers.googleWorkspace.excludedAs")} {exclusion.excludedRoles ? administratorRoles(exclusion.excludedRoles).toLowerCase() : tProvider("providers.googleWorkspace.anAccount")}
        {" "}{tProvider("providers.googleWorkspace.onDate")} <DateText value={exclusion.decidedAt} />: {exclusion.reason}
      </Text>
    </TightStack>
  );
}

function Differences({
  differences,
  busy,
  onReview,
}: {
  differences: readonly GoogleRosterDifferenceView[];
  busy: boolean;
  onReview: (difference: GoogleRosterDifferenceView) => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const account = (difference: GoogleRosterDifferenceView) => (
    <GoogleAccountName
      userId={difference.userId}
      email={difference.email}
      name={difference.name}
      supporting={difference.administrator && (
        <Text as="span" type="supporting" color="secondary">
          {administratorRoles(difference.administrator)}
        </Text>
      )}
    />
  );
  const facts = (difference: GoogleRosterDifferenceView) => (
    <TightStack>
      <Text as="span">{DIFFERENCE_LABELS[difference.kind]}</Text>
      <Text as="span" type="supporting" color="secondary">
        {differenceDescription(difference)}
      </Text>
      {difference.exclusion && <ReopenedExclusion difference={difference} exclusion={difference.exclusion} />}
    </TightStack>
  );
  const reviewButton = (difference: GoogleRosterDifferenceView) => (
    <Button
      label={tProvider("providers.googleWorkspace.review")}
      variant="secondary"
      isDisabled={busy}
      onClick={() => onReview(difference)}
    />
  );
  const narrowColumns: TableColumn<GoogleRosterDifferenceView>[] = [{
    key: "userId",
    header: tProvider("providers.common.administrator"),
    width: proportional(1),
    renderCell: (difference) => (
      <ContentStack>
        {account(difference)}
        {facts(difference)}
        <Actions stretchBelow="narrow">{reviewButton(difference)}</Actions>
      </ContentStack>
    ),
  }];
  const columns: TableColumn<GoogleRosterDifferenceView>[] = [
    {
      key: "userId",
      header: tProvider("providers.common.administrator"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: account,
    },
    {
      key: "kind",
      header: tProvider("providers.common.difference"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (difference) => (
        <TightStack>
          {facts(difference)}
          <Actions>{reviewButton(difference)}</Actions>
        </TightStack>
      ),
    },
  ];
  return (
    <Region
      level={3}
      title={tProvider("providers.common.differences")}
      meta={tProvider("providers.common.open", { v0: differences.length })}
      description={tProvider("providers.googleWorkspace.coverageStaysPartialUntilEveryDifferenceIsAccepted")}
    >
      <RegisterTable
        kind="log"
        aria-label={tProvider("providers.common.differences")}
        data={differences}
        idKey="userId"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}

function Entries({
  entries,
  seededAt,
  busy,
  onReturn,
}: {
  entries: readonly GoogleRosterEntry[];
  seededAt: string | null;
  busy: boolean;
  onReturn: (entry: GoogleRosterEntry) => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const count = (state: GoogleRosterEntry["state"]) => entries.filter((entry) => entry.state === state).length;
  const removed = count("removed");
  const excluded = count("excluded");
  const account = (entry: GoogleRosterEntry) => (
    <GoogleAccountName
      userId={entry.userId}
      email={entry.email}
      name={entry.name}
      supporting={(
        <Text as="span" type="supporting" color="secondary">
          {ENTRY_STATE_LABELS[entry.state]}
          {entry.excludedRoles ? tProvider("providers.googleWorkspace.covers", { v0: administratorRoles(entry.excludedRoles).toLowerCase() }) : ""}
        </Text>
      )}
    />
  );
  const decision = (entry: GoogleRosterEntry) => (
    <TightStack>
      {entry.decidedBy ? (
        <Person person={entry.decidedBy} secondary={<DateText value={entry.decidedAt} withTime />} />
      ) : (
        <Text as="span" type="supporting" color="secondary">
          {tProvider("providers.googleWorkspace.seededAtUpgrade")} <DateText value={entry.decidedAt} withTime />
        </Text>
      )}
      <Text as="span">{entry.reason ?? tProvider("providers.googleWorkspace.noReasonRecorded")}</Text>
    </TightStack>
  );
  const narrowColumns: TableColumn<GoogleRosterEntry>[] = [{
    key: "userId",
    header: tProvider("providers.common.administrator"),
    width: proportional(1),
    renderCell: (entry) => (
      <ContentStack>
        {account(entry)}
        {decision(entry)}
        {entry.state === "excluded" && (
          <Actions stretchBelow="narrow">
            <Button
              label={tProvider("providers.googleWorkspace.returnToRoster")}
              aria-label={tProvider("providers.googleWorkspace.returnToRoster2", { v0: entry.name ?? entry.email ?? tProvider("providers.googleWorkspace.thisAdministrator") })}
              variant="secondary"
              isDisabled={busy}
              onClick={() => onReturn(entry)}
            />
          </Actions>
        )}
      </ContentStack>
    ),
  }];
  const columns: TableColumn<GoogleRosterEntry>[] = [
    { key: "userId", header: tProvider("providers.common.administrator"), width: proportional(1, { minWidth: 0 }), renderCell: account },
    { key: "decidedBy", header: tProvider("providers.common.decision"), width: proportional(1, { minWidth: 0 }), renderCell: decision },
    ...(excluded > 0 ? [{
      key: "actions",
      header: <VisuallyHidden>{tProvider("providers.common.actions")}</VisuallyHidden>,
      width: pixel(72),
      renderCell: (entry: GoogleRosterEntry) =>
        entry.state === "excluded" ? (
          <MoreMenu
            label={tProvider("providers.common.actionsFor", { v0: entry.name ?? entry.email ?? tProvider("providers.googleWorkspace.thisAdministrator") })}
            alignment="end"
            isDisabled={busy}
            items={[{ label: tProvider("providers.googleWorkspace.returnToRoster"), onClick: () => onReturn(entry) }]}
          />
        ) : null,
    }] : []),
  ];
  return (
    <Region
      level={3}
      title={tProvider("providers.common.confirmedRoster")}
      meta={tProvider("providers.googleWorkspace.checkedExcluded", { v0: count("expected"), v1: excluded, v2: removed > 0 ? tProvider("providers.googleWorkspace.removedCount", { removed: formatCount(removed) }) : "" })}
      description={seededAt
        ? <>{tProvider("providers.googleWorkspace.theUpgradeOn")} <DateText value={seededAt} withTime /> {tProvider("providers.googleWorkspace.startedThisRosterFromTheRetiredServerAccount")}</>
        : undefined}
    >
      <RegisterTable
        kind="log"
        aria-label={tProvider("providers.common.confirmedRoster")}
        data={entries}
        idKey="userId"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}

export default function GoogleRosterSection({
  roster,
  busy,
  onReview,
  onReturn,
}: {
  roster: GoogleWorkspaceStatus["roster"];
  busy: boolean;
  onReview: (difference: GoogleRosterDifferenceView) => void;
  onReturn: (entry: GoogleRosterEntry) => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const empty = roster.entries.length === 0 && roster.differences.length === 0;
  return (
    <Region
      title={tProvider("providers.common.administratorRoster")}
      description={(
        <>
          {tProvider("providers.googleWorkspace.eachCollectionReadsRoleAssignmentsIncludingDelegatedRoles")}{" "}
          {roster.discoveredAt ? (
            <>{tProvider("providers.googleWorkspace.lastReadOn")} <DateText value={roster.discoveredAt} withTime />.</>
          ) : (
            tProvider("providers.googleWorkspace.roleAssignmentsHaveNotBeenReadInFull")
          )}
        </>
      )}
    >
      {empty ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={tProvider("providers.googleWorkspace.theFirstCollectionListsEveryAdministratorGoogleReports")}
        >
          {tProvider("providers.googleWorkspace.noAdministratorsConfirmedYet")}
        </EmptyState>
      ) : (
        <>
          {roster.differences.length > 0 && (
            <Differences differences={roster.differences} busy={busy} onReview={onReview} />
          )}
          {roster.entries.length > 0 && (
            <Entries entries={roster.entries} seededAt={roster.seededAt} busy={busy} onReturn={onReturn} />
          )}
        </>
      )}
    </Region>
  );
}
