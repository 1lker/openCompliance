import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useTranslation } from "react-i18next";
import { InlineFacts, RegisterTable, RowSummary } from "../ui/layout";
import { progressFacts, versionDateFact, versionText, VersionStateText } from "./labels";
import type { VersionSummary } from "./transport";

/**
 * Every version of the assessment, newest first, one two-line row each: the version and its state over how far it got,
 * with when it was completed or opened in the row's date slot (on its own line below 640 px, so it is never cut). Each
 * version opens as the assessment at that version; a completed one reads only.
 */
export function VersionsTab({ versions, shownVersion, hrefFor }: {
  versions: readonly VersionSummary[];
  shownVersion: number;
  hrefFor: (version: number) => string;
}) {
  const { t } = useTranslation("privacy");
  const columns: TableColumn<VersionSummary>[] = [{
    key: "version",
    header: t("hipaa.version"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (version) => (
      <RowSummary
        title={(
          <Link href={hrefFor(version.version)} aria-current={version.version === shownVersion ? "true" : undefined}>
            {versionText(version.version)}
          </Link>
        )}
        status={<VersionStateText state={version.state} />}
        meta={<InlineFacts items={progressFacts(version)} />}
        date={versionDateFact(version)}
        columns={[
          { key: "progress", size: "time", content: <InlineFacts items={progressFacts(version)} /> },
          { key: "date", size: "date", content: versionDateFact(version) },
        ]}
      />
    ),
  }];

  return (
    <RegisterTable
      kind="records"
      aria-label={t("hipaa.tabs.versions")}
      data={versions}
      idKey="version"
      columns={columns}
      isOneColumnList
    />
  );
}
