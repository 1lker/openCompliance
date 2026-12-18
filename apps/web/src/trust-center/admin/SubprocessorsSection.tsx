import { EmptyState as SearchEmpty, FilterBar } from "../../ui/layout";
import { useListSearch } from "../../routes/useListSearch";
import { useTranslation } from "react-i18next";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ToggleCard } from "../../ui/layout/SettingRow";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { workspaceHref } from "../../routes/paths";
import { ActionLink, ItemLines, RegisterTable } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { TrustStatus } from "../TrustStatus";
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
  const { t } = useTranslation("trust-center");
  const rows: SubprocessorRow[] = subprocessors.map((item, index) => ({
    ...item,
    rowKey: `${index}:${item.name}`,
  }));

  const search = useListSearch(t("searchVendors"));
  const visible = rows.filter((row) => search.matches(row.name, processingRoleLabels[row.processingRole]));
  const columns: TableColumn<SubprocessorRow>[] = [
    {
      key: "name",
      header: t("vendors.vendor"),
      width: proportional(2),
      renderCell: (row) => <WrittenText><bdi>{row.name}</bdi></WrittenText>,
    },
    {
      key: "processingRole",
      header: t("vendors.role"),
      width: proportional(1),
      renderCell: (row) => <Text>{processingRoleLabels[row.processingRole]}</Text>,
    },
    {
      key: "status",
      header: t("vendors.status"),
      width: proportional(1),
      renderCell: (row) => <TrustStatus kind="vendor" state={row.status} />,
    },
  ];

  const narrowColumns: TableColumn<SubprocessorRow>[] = [
    {
      key: "subprocessor",
      header: t("role.subprocessor"),
      width: proportional(1),
      renderCell: (row) => (
        <ItemLines
          lead={<WrittenText><bdi>{row.name}</bdi></WrittenText>}
          supporting={<Text type="supporting" color="secondary">{processingRoleLabels[row.processingRole]}</Text>}
          body={<TrustStatus kind="vendor" state={row.status} />}
        />
      ),
    },
  ];

  return (
    <>
      <ToggleCard title={t("vendors.show")} description={t("vendors.list")}
        checked={enabled} disabled={busy} onChange={(next) => next ? onTurnOn() : onRequestTurnOff()} />
      <Region
        title={t("vendors.register")}
      >
        <FilterBar>{search.input}</FilterBar>
        {rows.length && !visible.length ? (
          <SearchEmpty variant="no-results" />
        ) : rows.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={t("vendors.empty")}
            description={enabled
              ? t("vendors.public")
              : t("vendors.here")}
            actions={(
              <ActionLink href={workspaceHref("vendors")} label={t("vendors.open")} />
            )}
          />
        ) : (
          <RegisterTable
            kind="records"
            aria-label={t("vendors.title")}
            data={visible}
            idKey="rowKey"
            columns={columns}
            narrowColumns={narrowColumns}
            verticalAlign="middle"
          />
        )}
      </Region>
    </>
  );
}
