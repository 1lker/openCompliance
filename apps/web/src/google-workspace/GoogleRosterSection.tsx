import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Person } from "../ui/Person";
import { DIFFERENCE_DESCRIPTIONS, DIFFERENCE_LABELS, administratorRoles } from "./roster";
import type { GoogleRosterDifferenceView, GoogleRosterEntry, GoogleWorkspaceStatus } from "./types";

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
          columns={[
            {
              key: "userId",
              header: "Google user",
              width: proportional(1, { minWidth: 160 }),
              renderCell: (difference) => (
                <VStack gap={0.5}>
                  <Identifier value={difference.userId} label="Google user ID" />
                  {difference.administrator && (
                    <Text as="span" type="supporting" color="secondary">
                      {administratorRoles(difference.administrator)}
                    </Text>
                  )}
                </VStack>
              ),
            },
            {
              key: "kind",
              header: "Difference",
              width: proportional(1, { minWidth: 180 }),
              renderCell: (difference) => (
                <VStack gap={0.5}>
                  <Text as="span">{DIFFERENCE_LABELS[difference.kind]}</Text>
                  <Text as="span" type="supporting" color="secondary">
                    {DIFFERENCE_DESCRIPTIONS[difference.kind]}
                  </Text>
                </VStack>
              ),
            },
            {
              key: "action",
              header: "Decision",
              width: proportional(0.5, { minWidth: 110 }),
              renderCell: (difference) => (
                <Button
                  label="Review"
                  size="sm"
                  variant="secondary"
                  isDisabled={busy}
                  onClick={() => onReview(difference)}
                />
              ),
            },
          ]}
        />
      </VStack>
    </VStack>
  );
}

function Entries({ entries, seededAt }: { entries: readonly GoogleRosterEntry[]; seededAt: string | null }) {
  const headingId = useId();
  const included = entries.filter((entry) => !entry.excluded).length;
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={3} id={headingId}>
          Confirmed roster
        </Heading>
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {included} checked · {entries.length - included} excluded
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
          columns={[
            {
              key: "userId",
              header: "Google user",
              width: proportional(1, { minWidth: 160 }),
              renderCell: (entry) => (
                <VStack gap={0.5}>
                  <Identifier value={entry.userId} label="Google user ID" />
                  <Text as="span" type="supporting" color="secondary">
                    {entry.excluded ? "Excluded" : "Checked"}
                  </Text>
                </VStack>
              ),
            },
            {
              key: "decidedBy",
              header: "Decided",
              width: proportional(1, { minWidth: 160 }),
              renderCell: (entry) =>
                entry.decidedBy ? (
                  <Person person={entry.decidedBy} secondary={<DateText value={entry.decidedAt} withTime />} />
                ) : (
                  <Text as="span" type="supporting" color="secondary">
                    Seeded at upgrade · <DateText value={entry.decidedAt} withTime />
                  </Text>
                ),
            },
            {
              key: "reason",
              header: "Reason",
              width: proportional(1, { minWidth: 160 }),
              renderCell: (entry) => <Text as="span">{entry.reason ?? "Not recorded"}</Text>,
            },
          ]}
        />
      </VStack>
    </VStack>
  );
}

export default function GoogleRosterSection({
  roster,
  busy,
  onReview,
}: {
  roster: GoogleWorkspaceStatus["roster"];
  busy: boolean;
  onReview: (difference: GoogleRosterDifferenceView) => void;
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
          {roster.entries.length > 0 && <Entries entries={roster.entries} seededAt={roster.seededAt} />}
        </>
      )}
    </VStack>
  );
}
