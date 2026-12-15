import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { InlineFacts, RegisterTable, RowSummary } from "../ui/layout";
import { Person } from "../ui/Person";
import { countText, versionText, VersionStateText } from "./labels";
import type { PersonRef, VersionSummary } from "./transport";

function Recorded({ person, at }: { person: PersonRef | null; at: string | null }) {
  if (!person || !at) return <Text color="secondary">—</Text>;
  return <Person person={person} secondary={<DateText value={at} />} inline />;
}

/**
 * Every version of the assessment, newest first: its state, who opened and completed it, and how far it got. Each
 * version opens as the assessment at that version; a completed one reads only.
 */
export function VersionsTab({ versions, shownVersion, threatsTotal, hrefFor }: {
  versions: readonly VersionSummary[];
  shownVersion: number;
  threatsTotal: number;
  hrefFor: (version: number) => string;
}) {
  function title(version: VersionSummary) {
    return (
      <Link href={hrefFor(version.version)} aria-current={version.version === shownVersion ? "true" : undefined}>
        {versionText(version.version)}
      </Link>
    );
  }

  const columns: TableColumn<VersionSummary>[] = [
    {
      key: "version",
      header: "Version",
      width: proportional(1, { minWidth: 0 }),
      renderCell: title,
    },
    {
      key: "state",
      header: "State",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (version) => <VersionStateText state={version.state} />,
    },
    {
      key: "opened",
      header: "Opened",
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (version) => <Recorded person={version.openedBy} at={version.openedAt} />,
    },
    {
      key: "completed",
      header: "Completed",
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (version) => <Recorded person={version.completedBy} at={version.completedAt} />,
    },
    {
      key: "safeguards",
      header: "Safeguards answered",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (version) => <Text hasTabularNumbers>{countText(version.safeguardsAnswered, version.safeguardsTotal)}</Text>,
    },
    {
      key: "threats",
      header: "Threats rated",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (version) => <Text hasTabularNumbers>{countText(version.threatsRated, threatsTotal)}</Text>,
    },
  ];

  const narrowColumns: TableColumn<VersionSummary>[] = [{
    key: "version",
    header: "Version",
    renderCell: (version) => (
      <RowSummary
        title={title(version)}
        status={<VersionStateText state={version.state} />}
        meta={(
          <InlineFacts
            items={[
              `${countText(version.safeguardsAnswered, version.safeguardsTotal)} safeguards answered`,
              `${countText(version.threatsRated, threatsTotal)} threats rated`,
            ]}
          />
        )}
        date={<DateText value={version.completedAt ?? version.openedAt} />}
      />
    ),
  }];

  return (
    <RegisterTable
      kind="log"
      aria-label="Versions"
      data={versions}
      idKey="version"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
