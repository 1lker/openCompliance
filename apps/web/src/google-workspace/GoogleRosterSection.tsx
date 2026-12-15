import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, Region, RegisterTable, TightStack } from "../ui/layout";
import { Person } from "../ui/Person";
import { StatusMark } from "../ui/status/StatusMark";
import GoogleAccountName from "./GoogleAccountName";
import {
  DIFFERENCE_LABELS,
  ENTRY_STATE_LABELS,
  EXCLUDED_EARLIER,
  ROLE_CHANGED,
  administratorRoles,
  differenceDescription,
} from "./roster";
import type { GoogleRosterDifferenceView, GoogleRosterEntry, GoogleWorkspaceStatus } from "./types";

/** The earlier exclusion a difference reopened: the note, the reason and when it was decided. */
function ReopenedExclusion({ difference, exclusion }: { difference: GoogleRosterDifferenceView; exclusion: GoogleRosterEntry }) {
  return (
    <TightStack>
      <StatusMark form="attention" label={difference.cause === "roles_changed" ? ROLE_CHANGED : EXCLUDED_EARLIER} />
      <Text as="span" type="supporting" color="secondary">
        Excluded as {exclusion.excludedRoles ? administratorRoles(exclusion.excludedRoles).toLowerCase() : "an account"}
        {" "}on <DateText value={exclusion.decidedAt} />: {exclusion.reason}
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
      label="Review"
      variant="secondary"
      isDisabled={busy}
      onClick={() => onReview(difference)}
    />
  );
  const narrowColumns: TableColumn<GoogleRosterDifferenceView>[] = [{
    key: "userId",
    header: "Administrator",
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
      header: "Administrator",
      width: proportional(1, { minWidth: 0 }),
      renderCell: account,
    },
    {
      key: "kind",
      header: "Difference",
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
      title="Differences"
      meta={`${differences.length} open`}
      description="Coverage stays partial until every difference is accepted or excluded. The roster never changes on its own."
    >
      <RegisterTable
        kind="log"
        aria-label="Differences"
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
          {entry.excludedRoles ? ` · covers ${administratorRoles(entry.excludedRoles).toLowerCase()}` : ""}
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
          Seeded at upgrade · <DateText value={entry.decidedAt} withTime />
        </Text>
      )}
      <Text as="span">{entry.reason ?? "No reason recorded"}</Text>
    </TightStack>
  );
  const narrowColumns: TableColumn<GoogleRosterEntry>[] = [{
    key: "userId",
    header: "Administrator",
    width: proportional(1),
    renderCell: (entry) => (
      <ContentStack>
        {account(entry)}
        {decision(entry)}
        {entry.state === "excluded" && (
          <Actions stretchBelow="narrow">
            <Button
              label="Return to roster"
              aria-label={`Return to roster: ${entry.name ?? entry.email ?? "this administrator"}`}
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
    { key: "userId", header: "Administrator", width: proportional(1, { minWidth: 0 }), renderCell: account },
    { key: "decidedBy", header: "Decision", width: proportional(1, { minWidth: 0 }), renderCell: decision },
    ...(excluded > 0 ? [{
      key: "actions",
      header: <VisuallyHidden>Actions</VisuallyHidden>,
      width: pixel(72),
      renderCell: (entry: GoogleRosterEntry) =>
        entry.state === "excluded" ? (
          <MoreMenu
            label={`Actions for ${entry.name ?? entry.email ?? "this administrator"}`}
            alignment="end"
            isDisabled={busy}
            items={[{ label: "Return to roster", onClick: () => onReturn(entry) }]}
          />
        ) : null,
    }] : []),
  ];
  return (
    <Region
      level={3}
      title="Confirmed roster"
      meta={`${count("expected")} checked · ${excluded} excluded${removed > 0 ? ` · ${removed} removed` : ""}`}
      description={seededAt
        ? <>The upgrade on <DateText value={seededAt} withTime /> started this roster from the retired server account list.</>
        : undefined}
    >
      <RegisterTable
        kind="log"
        aria-label="Confirmed roster"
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
  const empty = roster.entries.length === 0 && roster.differences.length === 0;
  return (
    <Region
      title="Administrator roster"
      description={(
        <>
          Each collection reads role assignments, including delegated roles and roles held through
          groups, and compares them with the roster an operator confirmed.{" "}
          {roster.discoveredAt ? (
            <>Last read on <DateText value={roster.discoveredAt} withTime />.</>
          ) : (
            "Role assignments have not been read in full yet."
          )}
        </>
      )}
    >
      {empty ? (
        <EmptyState
          title="No administrators confirmed yet"
          description="The first collection lists every administrator Google reports as a difference to accept or exclude."
          headingLevel={3}
          isCompact
        />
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
