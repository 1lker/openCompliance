import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { workspaceHref } from "../../routes/paths";
import { ActionRegion } from "../../ui/ActionRegion";
import { LifecycleText } from "../../ui/status/LifecycleText";
import { WrittenText } from "../../ui/WrittenText";
import { processingRoleLabels } from "../../vendors/transport";
import type { PublicSubprocessor } from "../types";

const STACKED_QUERY = "(width < 40rem)";

type SubprocessorRow = PublicSubprocessor & { rowKey: string };

/**
 * DESIGN.md pattern 18 (ActionRegion toggle) + IAN-311: live read-only preview of in-use
 * subprocessors from the vendor register, hidden on the public Trust Center until turned on.
 */
export default function SubprocessorsSection({
  enabled,
  subprocessors,
  busy,
  onTurnOn,
  onRequestTurnOff,
}: {
  enabled: boolean;
  subprocessors: readonly PublicSubprocessor[];
  busy: boolean;
  onTurnOn: () => void;
  onRequestTurnOff: () => void;
}) {
  const isStacked = useMediaQuery(STACKED_QUERY);
  const rows: SubprocessorRow[] = subprocessors.map((item, index) => ({
    ...item,
    rowKey: `${index}:${item.name}`,
  }));

  const countLabel = subprocessors.length === 1
    ? "1 active subprocessor"
    : `${subprocessors.length} active subprocessors`;

  const columns: TableColumn<SubprocessorRow>[] = isStacked
    ? [
      {
        key: "subprocessor",
        header: "Subprocessor",
        width: proportional(1),
        renderCell: (row) => (
          <VStack gap={0.5}>
            <WrittenText weight="semibold"><bdi>{row.name}</bdi></WrittenText>
            <Text type="supporting" color="secondary">{processingRoleLabels[row.processingRole]}</Text>
            <LifecycleText kind="vendor" state={row.status} />
          </VStack>
        ),
      },
    ]
    : [
      {
        key: "name",
        header: "Vendor",
        width: proportional(2),
        renderCell: (row) => <WrittenText weight="semibold"><bdi>{row.name}</bdi></WrittenText>,
      },
      {
        key: "processingRole",
        header: "Processing role",
        width: proportional(1),
        renderCell: (row) => <Text>{processingRoleLabels[row.processingRole]}</Text>,
      },
      {
        key: "status",
        header: "Status",
        width: proportional(1),
        renderCell: (row) => <LifecycleText kind="vendor" state={row.status} />,
      },
    ];

  return (
    <ActionRegion
      title="Subprocessor list"
      meta={countLabel}
      description={(
        <>
          Read directly from <Link href={workspaceHref("vendors")} hasUnderline>Vendors</Link> with no second data entry.{" "}
          {enabled
            ? "Anonymous visitors can read this list on the public Trust Center."
            : "Hidden from public visitors until turned on."}
        </>
      )}
      actions={!enabled ? (
        <Button
          label="Turn on"
          variant="secondary"
          isLoading={busy}
          isDisabled={busy}
          onClick={onTurnOn}
        />
      ) : undefined}
      menu={enabled ? (
        <MoreMenu
          label="Subprocessor list actions"
          alignment="end"
          items={[
            {
              label: "Turn off",
              variant: "destructive" as const,
              isDisabled: busy,
              onClick: onRequestTurnOff,
            },
          ]}
        />
      ) : undefined}
    >
      {rows.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No active subprocessors"
          description={enabled
            ? "Mark an in-use vendor as a subprocessor in Vendors to list it on the public Trust Center."
            : "No in-use vendors are marked as subprocessors in Vendors yet."}
        />
      ) : (
        <Table
          aria-label="Subprocessors"
          data={rows}
          idKey="rowKey"
          density="compact"
          dividers="rows"
          hasHover
          verticalAlign="middle"
          columns={columns}
        />
      )}
    </ActionRegion>
  );
}
