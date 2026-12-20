import { DifferenceGroups } from "../connectors/DifferenceGroups";
import { connectorCount } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { RosterIdentity } from "../ui/layout/RosterIdentity";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { truncateMiddle } from "../ui/truncate";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, EmptyState, InlineFacts, Region, RegisterTable, TightStack } from "../ui/layout";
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
  const { t } = useTranslation("evidence-connectors");
  return (
    <TightStack>
      <LifecycleText kind="google_roster_difference" state={difference.cause === "roles_changed" ? "roles_changed" : "excluded_earlier"} />
      <Text as="span" type="supporting" color="secondary">
        {t("providers.googleWorkspace.excludedAs")} {exclusion.excludedRoles ? administratorRoles(exclusion.excludedRoles).toLowerCase() : t("providers.googleWorkspace.anAccount")}
        {" "}{t("providers.googleWorkspace.onDate")} <DateText value={exclusion.decidedAt} />: {exclusion.reason}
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
  const { t } = useTranslation("evidence-connectors");
  const label = (row: GoogleRosterDifferenceView) => {
    const kind = DIFFERENCE_LABELS[row.kind];
    if (row.kind !== "new") return kind;
    switch (row.cause) {
      case "roles_changed": return <>{kind} · {t("providers.googleWorkspace.rolesChanged")}</>;
      case "returned": return <>{kind} · {t("providers.googleWorkspace.returnedAdmin")}</>;
      case "found_at_upgrade": return <>{kind} · {t("providers.googleWorkspace.foundAtUpgrade")}</>;
      default: return kind;
    }
  };
  const reviewButton = (difference: GoogleRosterDifferenceView) => (
    <Button
      label={t("providers.googleWorkspace.review")}
      variant="secondary"
      isDisabled={busy}
      onClick={() => onReview(difference)}
    />
  );
  const account = (row: GoogleRosterDifferenceView) => (
    <RosterIdentity
      name={row.name ?? row.email ?? t("providers.common.id2", { v0: truncateMiddle(row.userId) })}
    >
      <InlineFacts items={[
        row.name !== null && row.email && <BreakAtSeparators value={row.email} />,
        row.administrator && administratorRoles(row.administrator),
      ]} />
      {row.exclusion && <ReopenedExclusion difference={row} exclusion={row.exclusion} />}
    </RosterIdentity>
  );
  const identity: TableColumn<GoogleRosterDifferenceView> = {
    key: "userId",
    header: t("providers.common.administrator"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: account,
  };
  const narrowColumns: TableColumn<GoogleRosterDifferenceView>[] = [
    {
      ...identity,
      renderCell: (row) => (
        <ContentStack>
          {account(row)}
          <Actions stretchBelow="narrow">{reviewButton(row)}</Actions>
        </ContentStack>
      ),
    },
  ];
  const columns: TableColumn<GoogleRosterDifferenceView>[] = [
    identity,
    // The button sits beside the difference it reviews, not under it.
    {
      key: "review",
      header: <VisuallyHidden>{t("providers.common.actions")}</VisuallyHidden>,
      width: pixel(120),
      align: "end",
      renderCell: reviewButton,
    },
  ];
  return (
    <Region
      level={3}
      title={t("providers.common.differences")}
      meta={t("providers.common.open", { v0: differences.length })}
      description={t("providers.googleWorkspace.coverageStaysPartialUntilEveryDifferenceIsAccepted")}
    >
      <DifferenceGroups name={t("providers.common.differences")}
        rows={differences}
        groupKey={(row) => row.kind === "new" ? row.cause ?? "became_administrator" : row.kind}
        label={label}
        explanation={differenceDescription}
      >
        {(group, labelledBy) => (
          <RegisterTable
            kind="log"
            aria-labelledby={labelledBy}
            data={group}
            idKey="userId"
            columns={columns}
            narrowColumns={narrowColumns}
          />
        )}
      </DifferenceGroups>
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
  const { t } = useTranslation("evidence-connectors");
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
          {entry.excludedRoles ? t("providers.googleWorkspace.covers", { v0: administratorRoles(entry.excludedRoles).toLowerCase() }) : ""}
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
          {t("providers.googleWorkspace.seededAtUpgrade")} <DateText value={entry.decidedAt} withTime />
        </Text>
      )}
      <Text as="span">{entry.reason ?? t("providers.googleWorkspace.noReasonRecorded")}</Text>
    </TightStack>
  );
  const narrowColumns: TableColumn<GoogleRosterEntry>[] = [{
    key: "userId",
    header: t("providers.common.administrator"),
    width: proportional(1),
    renderCell: (entry) => (
      <ContentStack>
        {account(entry)}
        {decision(entry)}
        {entry.state === "excluded" && (
          <Actions stretchBelow="narrow">
            <Button
              label={t("providers.googleWorkspace.returnToRoster")}
              aria-label={t("providers.googleWorkspace.returnToRoster2", { v0: entry.name ?? entry.email ?? t("providers.googleWorkspace.thisAdministrator") })}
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
    { key: "userId", header: t("providers.common.administrator"), width: proportional(1, { minWidth: 0 }), renderCell: account },
    { key: "decidedBy", header: t("providers.common.decision"), width: proportional(1, { minWidth: 0 }), renderCell: decision },
    ...(excluded > 0 ? [{
      key: "actions",
      header: <VisuallyHidden>{t("providers.common.actions")}</VisuallyHidden>,
      width: pixel(72),
      renderCell: (entry: GoogleRosterEntry) =>
        entry.state === "excluded" ? (
          <MoreMenu
            label={t("providers.common.actionsFor", { v0: entry.name ?? entry.email ?? t("providers.googleWorkspace.thisAdministrator") })}
            alignment="end"
            isDisabled={busy}
            items={[{ label: t("providers.googleWorkspace.returnToRoster"), onClick: () => onReturn(entry) }]}
          />
        ) : null,
    }] : []),
  ];
  return (
    <Region
      level={3}
      title={t("providers.common.confirmedRoster")}
      meta={t("providers.googleWorkspace.checkedExcluded", { v0: count("expected"), v1: excluded, v2: removed > 0 ? t("providers.googleWorkspace.removedCount", { removed: connectorCount(removed) }) : "" })}
      description={seededAt
        ? <>{t("providers.googleWorkspace.theUpgradeOn")} <DateText value={seededAt} withTime /> {t("providers.googleWorkspace.startedThisRosterFromTheRetiredServerAccount")}</>
        : undefined}
    >
      <RegisterTable
        kind="log"
        aria-label={t("providers.common.confirmedRoster")}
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
  const { t } = useTranslation("evidence-connectors");
  const empty = roster.entries.length === 0 && roster.differences.length === 0;
  return (
    <Region
      title={t("providers.common.administratorRoster")}
      // What a collection reads waits behind the title's (i); when the roster was read sits short beside the title: the
      // band holds a title, not a paragraph (Linear).
      description={t("providers.googleWorkspace.eachCollectionReadsRoleAssignmentsIncludingDelegatedRoles")}
      meta={empty ? undefined : roster.discoveredAt
        ? <>{t("providers.googleWorkspace.lastReadOn")} <DateText value={roster.discoveredAt} withTime /></>
        : t("providers.googleWorkspace.roleAssignmentsHaveNotBeenReadInFull")}
    >
      {empty ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={t("providers.googleWorkspace.theFirstCollectionListsEveryAdministratorGoogleReports")}
        >
          {t("providers.googleWorkspace.noAdministratorsConfirmedYet")}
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
