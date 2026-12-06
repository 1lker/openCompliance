import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { Fact } from "../ui/Fact";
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
    <VStack gap={1}>
      {entry.rationale && <WrittenText>{entry.rationale}</WrittenText>}
      {entry.controlApplicabilityRationale && (
        <WrittenText type={entry.rationale ? "supporting" : "body"} color={entry.rationale ? "secondary" : undefined}>
          {entry.rationale ? `Control rationale: ${entry.controlApplicabilityRationale}` : entry.controlApplicabilityRationale}
        </WrittenText>
      )}
    </VStack>
  );
}

function StatementControlTable({ entries, total, showCount, narrow }: {
  entries: readonly StatementEntry[];
  total: number;
  showCount: boolean;
  narrow: boolean;
}) {
  const columns: TableColumn<StatementEntry>[] = narrow
    ? [{
      key: "control",
      header: "Control",
      width: proportional(1),
      renderCell: (entry) => {
        const rationaleText = [entry.rationale, entry.controlApplicabilityRationale].filter(Boolean).join(" — ");
        return (
          <VStack gap={1}>
            <Text weight="semibold">{entry.controlTitle}</Text>
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>Revision {entry.controlRevision}</Fact>
              <Fact>{applicabilityLabels[entry.applicability]}</Fact>
              <Fact>{entry.implementationStatus ? implementationLabels[entry.implementationStatus] : "Not recorded"}</Fact>
            </Text>
            <VStack gap={0.5}>
              <WrittenText color="secondary">Scope: {entry.controlScope}</WrittenText>
              {rationaleText && <WrittenText>{rationaleText}</WrittenText>}
            </VStack>
          </VStack>
        );
      },
    }]
    : [
      {
        key: "control",
        header: "Control",
        width: proportional(2),
        renderCell: (entry) => (
          <VStack gap={0.5}>
            <Text weight="semibold">{entry.controlTitle}</Text>
            <Text type="supporting" color="secondary">Revision {entry.controlRevision}</Text>
            <WrittenText type="supporting" color="secondary">{entry.controlScope}</WrittenText>
          </VStack>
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

  return (
    <VStack gap={2}>
      {showCount && (
        <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
          Showing {entries.length} of {total} {total === 1 ? "control" : "controls"}
        </Text>
      )}
      <Table
        aria-label="Statement controls"
        data={[...entries]}
        columns={columns}
        idKey="controlId"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="top"
      />
    </VStack>
  );
}

function AutoNarrowStatementControlList({ entries, total, showCount }: {
  entries: readonly StatementEntry[];
  total: number;
  showCount: boolean;
}) {
  const narrow = useIsNarrow();
  return <StatementControlTable entries={entries} total={total} showCount={showCount} narrow={narrow} />;
}

/**
 * Compact table of the control revisions pinned to an applicability statement (IAN-290, DESIGN.md 4.3).
 * Shows control names, revisions, applicability, implementation status and rationale with no raw ID chips.
 */
export default function StatementControlList({ entries, total, showCount = true, narrow }: {
  entries: readonly StatementEntry[];
  total: number;
  /** Callers that place the count in a `Region` heading set this to false so the count is shown once. */
  showCount?: boolean;
  /** Pass from a parent screen that already calls `useIsNarrow()`. */
  narrow?: boolean;
}) {
  if (narrow === undefined) {
    return <AutoNarrowStatementControlList entries={entries} total={total} showCount={showCount} />;
  }
  return <StatementControlTable entries={entries} total={total} showCount={showCount} narrow={narrow} />;
}
