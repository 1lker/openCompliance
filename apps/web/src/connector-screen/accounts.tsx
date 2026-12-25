import { translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { ConnectorProvider } from "../connectors/transport";
import { InlineFacts, MachineText, RegisterTable, TightStack } from "../ui/layout";
import { NamedCell, Quiet, RunFigures, RunRegion, type RunFigure } from "./parts";
import { useRunNotice } from "./runNotice";

/** One account or space a run judged, in the words the account-listing connectors share. */
export type ResultRow = {
  id: string;
  name: string;
  /** The email address or key people match the row by, shown under its name. */
  identifier: string | null;
  /** The role or kind the source reports, where it reports one. */
  detail: string | null;
  /** Whether the row counts towards the test; one left out is not listed. */
  inScope: boolean;
  /** Rows that need someone first. */
  order: number;
  standing: ReactNode;
};

function ResultTable({ rows, label, nameHeader, detailHeader, standingHeader }: {
  rows: readonly ResultRow[];
  label: string;
  nameHeader: string;
  detailHeader: string | null;
  standingHeader?: string;
}) {
  const { t } = useTranslation("workspace-admin");
  const columns: TableColumn<ResultRow>[] = [
    {
      key: "id", header: nameHeader, width: proportional(1.6, { minWidth: 0 }),
      renderCell: (row) => <NamedCell name={row.name} id={row.identifier} />,
    },
    ...(detailHeader === null ? [] : [{
      key: "detail", header: detailHeader, width: proportional(0.8, { minWidth: 0 }),
      renderCell: (row: ResultRow) => row.detail ?? <Quiet>{t("connections.notReported")}</Quiet>,
    }]),
    { key: "standing", header: standingHeader ?? t("connections.result"), width: proportional(1.2, { minWidth: 0 }), renderCell: (row) => row.standing },
  ];
  const narrowColumns: TableColumn<ResultRow>[] = [{
    key: "id", header: nameHeader, width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <Text weight="semibold">{row.name}</Text>
        <InlineFacts
          items={[
            row.identifier && row.identifier !== row.name ? <MachineText type="supporting" color="secondary">{row.identifier}</MachineText> : null,
            row.detail,
          ]}
        />
        {row.standing}
      </TightStack>
    ),
  }];
  return <RegisterTable kind="log" aria-label={label} data={rows} idKey="id" columns={columns} narrowColumns={narrowColumns} />;
}

/** The region of an account-listing connector: the test's settings, the latest run's figures, and the rows it judged. */
export function ResultRegion({ provider, title, ruleId, disconnected, parameters, unsetNamed, hasSettings, resultNamed = false, assessment, rows, figuresLabel, figures, nameHeader, detailHeader, standingHeader, unreadText, emptyText, suggestion }: {
  provider: ConnectorProvider;
  title: string;
  ruleId: string;
  disconnected: boolean;
  parameters: readonly { label: string; value: string; isUnset?: boolean }[];
  unsetNamed?: boolean;
  /** False when the test has no settings, so the region shows no `Test settings` link. */
  hasSettings?: boolean;
  /** The page's notice names the setting the run waits for, so the region shows no result or reason under it. */
  resultNamed?: boolean;
  assessment: { coverage: string; reason: string } | null;
  rows: readonly ResultRow[];
  figuresLabel: string;
  figures: readonly RunFigure[];
  nameHeader: string;
  detailHeader: string | null;
  /** The last column's name where it says something other than a result, such as a role. */
  standingHeader?: string;
  unreadText: string;
  emptyText: string;
  suggestion?: ReactNode;
}) {
  const { sourceNamed } = useRunNotice();
  const listed = rows
    .filter((row) => row.inScope)
    .sort((a, b) => a.order - b.order || a.name.localeCompare(b.name, "en"));
  return (
    <RunRegion provider={provider} title={title} ruleId={ruleId} hasRun={assessment !== null} disconnected={disconnected} parameters={parameters} unsetNamed={unsetNamed} hasSettings={hasSettings} suggestion={suggestion}>
      {assessment && !resultNamed && (assessment.coverage === "unknown" ? (
        // The page's notice already says why nothing was read.
        sourceNamed ? null : <Quiet>{assessment.reason.trim() || unreadText}</Quiet>
      ) : (
        <>
          <RunFigures label={figuresLabel} figures={figures} />
          {listed.length > 0
            ? <ResultTable rows={listed} label={title} nameHeader={nameHeader} detailHeader={detailHeader} standingHeader={standingHeader} />
            : <Quiet>{emptyText}</Quiet>}
        </>
      ))}
    </RunRegion>
  );
}

/** The run failures every token connector shares, named for the connector. */
export function tokenFailures(label: () => string) {
  return {
    secret_unreadable: {
      get title() { return translate("connections.tokenUnreadable"); },
      get description() { return translate("connections.tokenFileHint"); },
    },
    token_refused: {
      get title() { return translate("connections.refused", { label: label() }); },
      get description() { return translate("connections.tokenDeniedHint"); },
    },
    unavailable: {
      get title() { return translate("connections.unreachable", { label: label() }); },
      get description() { return translate("connections.unreachableHint", { label: label() }); },
    },
  };
}
