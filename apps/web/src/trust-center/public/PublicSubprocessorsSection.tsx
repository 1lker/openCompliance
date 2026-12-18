import { useTranslation } from "react-i18next";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMemo } from "react";
import { ItemLines, PublicPanel, RegisterTable } from "../../ui/layout";
import { PUBLIC_SECTIONS } from "./sections";
import { Region } from "../../ui/Region";
import { TrustStatus } from "../TrustStatus";
import { WrittenText } from "../../ui/WrittenText";
import { publicProcessingRoleLabels, type PublicSubprocessor } from "./types";

type SubprocessorRow = PublicSubprocessor & { rowKey: string };

/**
 * Read-only public list of subprocessors from the vendor register (IAN-311). Rendered only when
 * the operator has enabled the subprocessor list and at least one active subprocessor exists,
 * showing strictly vendor name, processing role, and status.
 */
export function PublicSubprocessorsSection({
  enabled,
  subprocessors,
}: {
  enabled: boolean;
  subprocessors: readonly PublicSubprocessor[];
}) {
  const { t } = useTranslation("trust-center");
  const rows = useMemo<SubprocessorRow[]>(
    () => subprocessors.map((item, index) => ({ ...item, rowKey: `${index}:${item.name}` })),
    [subprocessors],
  );
  const columns = useMemo<TableColumn<SubprocessorRow>[]>(
    () => [
      {
        key: "name",
        header: t("vendors.vendor"),
        width: proportional(2),
        renderCell: (row) => <WrittenText weight="semibold"><bdi>{row.name}</bdi></WrittenText>,
      },
      {
        key: "processingRole",
        header: t("vendors.role"),
        width: proportional(1),
        renderCell: (row) => <Text>{t(publicProcessingRoleLabels[row.processingRole])}</Text>,
      },
      {
        key: "status",
        header: t("vendors.status"),
        width: proportional(1),
        renderCell: (row) => <TrustStatus kind="vendor" state={row.status} />,
      },
    ],
    [t],
  );
  const narrowColumns = useMemo<TableColumn<SubprocessorRow>[]>(
    () => [
      {
        key: "subprocessor",
        header: t("role.subprocessor"),
        width: proportional(1),
        renderCell: (row) => (
          <ItemLines
            lead={<WrittenText weight="semibold"><bdi>{row.name}</bdi></WrittenText>}
            supporting={<Text type="supporting" color="secondary">{t(publicProcessingRoleLabels[row.processingRole])}</Text>}
            body={<TrustStatus kind="vendor" state={row.status} />}
          />
        ),
      },
    ],
    [t],
  );

  if (!enabled || rows.length === 0) return null;

  return (
    <Region
      title={t("vendors.title")}
      headingId={PUBLIC_SECTIONS.subprocessors}
      level={2}
      description={t("visitor.vendors")}
      isDescriptionShown
    >
      <PublicPanel>
      <RegisterTable
        kind="records"
        aria-label={t("vendors.title")}
        data={rows}
        idKey="rowKey"
        columns={columns}
        narrowColumns={narrowColumns}
        verticalAlign="middle"
      />
      </PublicPanel>
    </Region>
  );
}
