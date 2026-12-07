import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMemo } from "react";
import { Region } from "../../ui/Region";
import { LifecycleText } from "../../ui/status/LifecycleText";
import { publicProcessingRoleLabels, type PublicSubprocessor } from "./types";

const NARROW_QUERY = "(width < 40rem)";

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
  const narrow = useMediaQuery(NARROW_QUERY);
  const rows = useMemo<SubprocessorRow[]>(
    () => subprocessors.map((item, index) => ({ ...item, rowKey: `${index}:${item.name}` })),
    [subprocessors],
  );
  const columns = useMemo<TableColumn<SubprocessorRow>[]>(
    () => (narrow
      ? [{
        key: "subprocessor",
        header: "Subprocessor",
        width: proportional(1),
        renderCell: (row) => (
          <VStack gap={1}>
            <Text weight="semibold">{row.name}</Text>
            <Text type="supporting" color="secondary">{publicProcessingRoleLabels[row.processingRole]}</Text>
            <LifecycleText kind="vendor" state={row.status} />
          </VStack>
        ),
      }]
      : [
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
      ]),
    [narrow],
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
        <Table
          aria-label="Subprocessors"
          data={rows}
          idKey="rowKey"
          density="compact"
          dividers="rows"
          verticalAlign="middle"
          columns={columns}
        />
      )}
    </Region>
  );
}
