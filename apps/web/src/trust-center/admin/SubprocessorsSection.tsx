import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { workspaceHref } from "../../routes/paths";
import { ItemLines, RegisterTable } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { LifecycleText } from "../../ui/status/LifecycleText";
import { WrittenText } from "../../ui/WrittenText";
import { processingRoleLabels } from "../../vendors/transport";
import type { PublicSubprocessor } from "../types";

type SubprocessorRow = PublicSubprocessor & { rowKey: string };

/**
 * DESIGN.md pattern 18 (Region toggle) + IAN-311: live read-only preview of in-use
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
  const rows: SubprocessorRow[] = subprocessors.map((item, index) => ({
    ...item,
    rowKey: `${index}:${item.name}`,
  }));

  const columns: TableColumn<SubprocessorRow>[] = [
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

  const narrowColumns: TableColumn<SubprocessorRow>[] = [
    {
      key: "subprocessor",
      header: "Subprocessor",
      width: proportional(1),
      renderCell: (row) => (
        <ItemLines
          lead={<WrittenText weight="semibold"><bdi>{row.name}</bdi></WrittenText>}
          supporting={<Text type="supporting" color="secondary">{processingRoleLabels[row.processingRole]}</Text>}
          body={<LifecycleText kind="vendor" state={row.status} />}
        />
      ),
    },
  ];

  return (
    <Region
      title="Subprocessor list"
      meta={!enabled ? "Hidden" : undefined}
      description={(
        <>
          In-use subprocessors from <Link href={workspaceHref("vendors")}>Vendors</Link>.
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
              ...(rows.length > 0 ? { variant: "destructive" as const } : {}),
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
          title="No in-use subprocessors"
          description={enabled
            ? "Mark an in-use vendor as a subprocessor to list it on the public Trust Center."
            : "Mark an in-use vendor as a subprocessor to list it here."}
          actions={(
            <Link href={workspaceHref("vendors")}>
              Open Vendors
            </Link>
          )}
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
