import { EmptyState } from "@astryxdesign/core/EmptyState";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMemo } from "react";
import { ItemLines, RegisterTable } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { LifecycleText } from "../../ui/status/LifecycleText";
import { publicProcessingRoleLabels, type PublicSubprocessor } from "./types";

type SubprocessorRow = PublicSubprocessor & { rowKey: string };

function subprocessorCountText(count: number): string {
  return count === 1 ? "1 subprocessor" : `${count} subprocessors`;
}

/**
 * Read-only public list of subprocessors from the vendor register (IAN-311). Rendered only when
 * the operator has enabled the subprocessor list, showing strictly vendor name, processing role,
 * and status.
 */
export function PublicSubprocessorsSection({
  enabled,
  subprocessors,
}: {
  enabled: boolean;
  subprocessors: readonly PublicSubprocessor[];
}) {
  const rows = useMemo<SubprocessorRow[]>(
    () => subprocessors.map((item, index) => ({ ...item, rowKey: `${index}:${item.name}` })),
    [subprocessors],
  );
  const columns = useMemo<TableColumn<SubprocessorRow>[]>(
    () => [
      {
        key: "name",
        header: "Vendor",
        width: proportional(2),
        renderCell: (row) => <Text>{row.name}</Text>,
      },
      {
        key: "processingRole",
        header: "Processing role",
        width: proportional(1),
        renderCell: (row) => <Text>{publicProcessingRoleLabels[row.processingRole]}</Text>,
      },
      {
        key: "status",
        header: "Status",
        width: proportional(1),
        renderCell: (row) => <LifecycleText kind="vendor" state={row.status} />,
      },
    ],
    [],
  );
  const narrowColumns = useMemo<TableColumn<SubprocessorRow>[]>(
    () => [
      {
        key: "subprocessor",
        header: "Subprocessor",
        width: proportional(1),
        renderCell: (row) => (
          <ItemLines
            lead={<Text weight="semibold">{row.name}</Text>}
            supporting={<Text type="supporting" color="secondary">{publicProcessingRoleLabels[row.processingRole]}</Text>}
            body={<LifecycleText kind="vendor" state={row.status} />}
          />
        ),
      },
    ],
    [],
  );

  if (!enabled) return null;

  return (
    <Region
      title="Subprocessors"
      level={2}
      meta={rows.length > 0 ? subprocessorCountText(rows.length) : undefined}
      description="Vendors recorded as subprocessors that process data on this organization's behalf."
    >
      {rows.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No subprocessors listed"
          description="No vendors are currently listed as subprocessors."
        />
      ) : (
        <RegisterTable
          kind="records"
          aria-label="Subprocessors"
          data={rows}
          idKey="rowKey"
          columns={columns}
          narrowColumns={narrowColumns}
          verticalAlign="middle"
        />
      )}
    </Region>
  );
}
