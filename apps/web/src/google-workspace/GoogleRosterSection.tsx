import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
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
    <VStack gap={0.5}>
      <StatusMark form="attention" label={difference.cause === "roles_changed" ? ROLE_CHANGED : EXCLUDED_EARLIER} />
      <Text as="span" type="supporting" color="secondary">
        Excluded as {exclusion.excludedRoles ? administratorRoles(exclusion.excludedRoles).toLowerCase() : "an account"}
        {" "}on <DateText value={exclusion.decidedAt} />: {exclusion.reason}
      </Text>
    </VStack>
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
  const headingId = useId();
  const isNarrow = useIsNarrow();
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
    <VStack gap={1}>
      <VStack gap={0.5}>
        <Text as="span">{DIFFERENCE_LABELS[difference.kind]}</Text>
        <Text as="span" type="supporting" color="secondary">
          {differenceDescription(difference)}
        </Text>
      </VStack>
      {difference.exclusion && <ReopenedExclusion difference={difference} exclusion={difference.exclusion} />}
    </VStack>
  );
  const review = (difference: GoogleRosterDifferenceView, isFull: boolean) => (
    <Button
      label="Review"
      size="sm"
      variant="secondary"
      width={isFull ? "100%" : undefined}
      isDisabled={busy}
      onClick={() => onReview(difference)}
    />
  );
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={3} id={headingId}>
          Differences
        </Heading>
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {differences.length} open
        </Text>
      </HStack>
      <Banner
        status="warning"
        title="Coverage stays partial until every difference is accepted or excluded"
        description="Google reports administrators that differ from the confirmed roster. The roster never changes on its own."
      />
      <VStack className="gws-table-scroll">
        <Table
          aria-labelledby={headingId}
          data={[...differences]}
          idKey="userId"
          density="compact"
          dividers="rows"
          columns={isNarrow ? [{
            key: "userId",
            header: "Administrator",
            width: proportional(1),
            renderCell: (difference) => (
              <VStack gap={2}>
                {account(difference)}
                {facts(difference)}
                {review(difference, true)}
              </VStack>
            ),
          }] : [
            {
              key: "userId",
              header: "Administrator",
              width: proportional(1, { minWidth: 140 }),
              renderCell: account,
            },
            {
              key: "kind",
              header: "Difference",
              width: proportional(1, { minWidth: 140 }),
              renderCell: (difference) => (
                <VStack gap={1} hAlign="start">
                  {facts(difference)}
                  {review(difference, false)}
                </VStack>
              ),
            },
          ]}
        />
      </VStack>
    </VStack>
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
  const headingId = useId();
  const isNarrow = useIsNarrow();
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
    <VStack gap={1}>
      {entry.decidedBy ? (
        <Person person={entry.decidedBy} secondary={<DateText value={entry.decidedAt} withTime />} />
      ) : (
        <Text as="span" type="supporting" color="secondary">
          Seeded at upgrade · <DateText value={entry.decidedAt} withTime />
        </Text>
      )}
      <Text as="span">{entry.reason ?? "No reason recorded"}</Text>
    </VStack>
  );
  const columns: TableColumn<GoogleRosterEntry>[] = isNarrow
    ? [{
      key: "userId",
      header: "Administrator",
      width: proportional(1),
      renderCell: (entry) => (
        <VStack gap={2}>
          {account(entry)}
          {decision(entry)}
          {entry.state === "excluded" && (
            <Button
              label="Return to roster"
              aria-label={`Return to roster: ${entry.name ?? entry.email ?? "this administrator"}`}
              size="sm"
              variant="secondary"
              width="100%"
              isDisabled={busy}
              onClick={() => onReturn(entry)}
            />
          )}
        </VStack>
      ),
    }]
    : [
      { key: "userId", header: "Administrator", width: proportional(1, { minWidth: 140 }), renderCell: account },
      { key: "decidedBy", header: "Decision", width: proportional(1, { minWidth: 140 }), renderCell: decision },
      ...(excluded > 0 ? [{
        key: "actions",
        header: "Actions",
        width: pixel(72),
        renderCell: (entry: GoogleRosterEntry) =>
          entry.state === "excluded" ? (
            <MoreMenu
              label={`Actions for ${entry.name ?? entry.email ?? "this administrator"}`}
              size="lg"
              alignment="end"
              isDisabled={busy}
              items={[{ label: "Return to roster", onClick: () => onReturn(entry) }]}
            />
          ) : null,
      }] : []),
    ];
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={3} id={headingId}>
          Confirmed roster
        </Heading>
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {count("expected")} checked · {excluded} excluded{removed > 0 ? ` · ${removed} removed` : ""}
        </Text>
      </HStack>
      {seededAt && (
        <Text as="p" type="supporting" color="secondary">
          The upgrade on <DateText value={seededAt} withTime /> started this roster from the retired
          OPEN_COMPLIANCE_GOOGLE_USER_IDS list.
        </Text>
      )}
      <VStack className="gws-table-scroll">
        <Table
          aria-labelledby={headingId}
          data={[...entries]}
          idKey="userId"
          density="compact"
          dividers="rows"
          columns={columns}
        />
      </VStack>
    </VStack>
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
  const headingId = useId();
  const empty = roster.entries.length === 0 && roster.differences.length === 0;
  return (
    <VStack as="section" aria-labelledby={headingId} gap={4} className="gws-surface gws-surface-padded">
      <VStack gap={1}>
        <Heading level={2} id={headingId}>
          Administrator roster
        </Heading>
        <Text as="p" color="secondary">
          Each collection reads role assignments, including delegated roles and roles held through
          groups, and compares them with the roster an operator confirmed.{" "}
          {roster.discoveredAt ? (
            <>
              Last read on <DateText value={roster.discoveredAt} withTime />.
            </>
          ) : (
            "Role assignments have not been read in full yet."
          )}
        </Text>
      </VStack>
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
    </VStack>
  );
}
