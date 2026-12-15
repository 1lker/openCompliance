import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { DateText } from "../ui/DateText";
import { InlineFacts, RegisterTable, RowSummary } from "../ui/layout";
import { Person } from "../ui/Person";
import { countText, versionText, VersionStateText } from "./labels";
import type { PersonRef, VersionSummary } from "./transport";

function Recorded({ person, at }: { person: PersonRef; at: string }) {
  return <Person person={person} secondary={<DateText value={at} />} inline />;
}

function progress(version: VersionSummary, threatsTotal: number) {
  return (
    <InlineFacts
      items={[
        `${countText(version.safeguardsAnswered, version.safeguardsTotal)} safeguards answered`,
        `${countText(version.threatsRated, threatsTotal)} threats rated`,
      ]}
    />
  );
}

/**
 * Every version of the assessment, newest first: how far it got, who opened it and who completed it. Each version
 * opens as the assessment at that version; a completed one reads only.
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

  function completed(version: VersionSummary) {
    return version.completedBy && version.completedAt
      ? <Recorded person={version.completedBy} at={version.completedAt} />
      : <VersionStateText state={version.state} />;
  }

  const columns: TableColumn<VersionSummary>[] = [
    {
      key: "version",
      header: "Version",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (version) => <RowSummary title={title(version)} meta={progress(version, threatsTotal)} />,
    },
    {
      key: "opened",
      header: "Opened",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (version) => <Recorded person={version.openedBy} at={version.openedAt} />,
    },
    {
      key: "completed",
      header: "Completed",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: completed,
    },
  ];

  const narrowColumns: TableColumn<VersionSummary>[] = [{
    key: "version",
    header: "Version",
    renderCell: (version) => (
      <RowSummary
        title={title(version)}
        status={<VersionStateText state={version.state} />}
        meta={progress(version, threatsTotal)}
        date={<DateText value={version.completedAt ?? version.openedAt} />}
      />
    ),
  }];

  return (
    <RegisterTable
      kind="records"
      aria-label="Versions"
      data={versions}
      idKey="version"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
