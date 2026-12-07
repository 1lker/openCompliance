import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { InlineFact, InlineFacts, ItemLines, RegisterTable, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { applicabilityLabels, implementationLabels, type StatementEntry } from "./transport";

function ImplementationText({ entry }: { entry: StatementEntry }) {
  return entry.implementationStatus
    ? <Text>{implementationLabels[entry.implementationStatus]}</Text>
    : <Text color="secondary">Not recorded</Text>;
}

function RationaleCell({ entry }: { entry: StatementEntry }) {
  if (!entry.rationale && !entry.controlApplicabilityRationale) {
    return <Text color="secondary">None recorded</Text>;
  }
  return (
    <TightStack>
      {entry.rationale && <WrittenText>{entry.rationale}</WrittenText>}
      {entry.controlApplicabilityRationale && (
        <WrittenText type={entry.rationale ? "supporting" : undefined} color={entry.rationale ? "secondary" : undefined}>
          {entry.rationale ? `Control rationale: ${entry.controlApplicabilityRationale}` : entry.controlApplicabilityRationale}
        </WrittenText>
      )}
    </TightStack>
  );
}

/**
 * Table of the control revisions pinned to an applicability statement (IAN-290, DESIGN.md 4.3).
 * Shows control names, revisions, applicability, implementation status and rationale with no raw ID chips.
 */
export default function StatementControlList({ entries, total, showCount = true, pagination }: {
  entries: readonly StatementEntry[];
  total: number;
  /** Callers that place the count in a `Region` heading set this to false so the count is shown once. */
  showCount?: boolean;
  pagination?: ReactNode;
}) {
  const narrowColumns: TableColumn<StatementEntry>[] = [{
    key: "control",
    header: "Control",
    width: proportional(1),
    renderCell: (entry) => {
      const rationaleText = [entry.rationale, entry.controlApplicabilityRationale].filter(Boolean).join(" — ");
      return (
        <ItemLines
          lead={<Text weight="semibold">{entry.controlTitle}</Text>}
          supporting={(
            <InlineFacts>
              <InlineFact>Revision {entry.controlRevision}</InlineFact>
              <InlineFact>{applicabilityLabels[entry.applicability]}</InlineFact>
              <InlineFact>{entry.implementationStatus ? implementationLabels[entry.implementationStatus] : "Not recorded"}</InlineFact>
            </InlineFacts>
          )}
        >
          <TightStack>
            <WrittenText color="secondary">Scope: {entry.controlScope}</WrittenText>
            {rationaleText && <WrittenText>{rationaleText}</WrittenText>}
          </TightStack>
        </ItemLines>
      );
    },
  }];

  const columns: TableColumn<StatementEntry>[] = [
    {
      key: "control",
      header: "Control",
      width: proportional(2),
      renderCell: (entry) => (
        <TightStack>
          <Text weight="semibold">{entry.controlTitle}</Text>
          <Text type="supporting" color="secondary">Revision {entry.controlRevision}</Text>
          <WrittenText type="supporting" color="secondary">{entry.controlScope}</WrittenText>
        </TightStack>
      ),
    },
    {
      key: "applicability",
      header: "Applicability",
      width: proportional(1),
      renderCell: (entry) => <Text>{applicabilityLabels[entry.applicability]}</Text>,
    },
    {
      key: "implementation",
      header: "Implementation",
      width: proportional(1),
      renderCell: (entry) => <ImplementationText entry={entry} />,
    },
    {
      key: "rationale",
      header: "Rationale",
      width: proportional(2),
      renderCell: (entry) => <RationaleCell entry={entry} />,
    },
  ];

  const table = (
    <RegisterTable
      kind="records"
      aria-label="Statement controls"
      data={entries}
      columns={columns}
      narrowColumns={narrowColumns}
      idKey="controlId"
      verticalAlign="top"
      pagination={pagination}
    />
  );

  if (!showCount) return table;

  return (
    <TightStack>
      <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
        Showing {entries.length} of {total} {total === 1 ? "control" : "controls"}
      </Text>
      {table}
    </TightStack>
  );
}
