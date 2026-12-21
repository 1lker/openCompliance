import { useTranslation } from "react-i18next";
import { Building2 } from "lucide-react";
import { PublicPanel, PublicSection, PublicVendor, PublicVendorList } from "../../ui/layout";
import { MarkEmblem } from "../../ui/marks/Mark";
import { vendorMark } from "../../ui/marks/vendorMark";
import { PUBLIC_SECTIONS } from "./sections";
import { TrustStatus } from "../TrustStatus";
import { publicProcessingRoleLabels, type PublicSubprocessor } from "./types";

/**
 * Read-only public list of subprocessors from the vendor register (IAN-311). Rendered only when
 * the operator has enabled the subprocessor list and at least one active subprocessor exists,
 * showing strictly vendor name, processing role, and status, with the logo of the catalog vendor the
 * record was started from; a vendor typed by hand, or one the manifest has no logo for, keeps the neutral tile.
 */
export function PublicSubprocessorsSection({
  enabled,
  subprocessors,
}: {
  enabled: boolean;
  subprocessors: readonly PublicSubprocessor[];
}) {
  const { t } = useTranslation("trust-center");
  if (!enabled || subprocessors.length === 0) return null;

  return (
    <PublicSection
      id={PUBLIC_SECTIONS.subprocessors}
      title={t("vendors.title")}
      icon={<Building2 size={18} />}
      description={t("visitor.vendors")}
    >
      <PublicPanel>
        <PublicVendorList aria-label={t("vendors.title")}>
          {subprocessors.map((item, index) => {
            const mark = vendorMark(item.catalogVendorId);
            return (
            <PublicVendor
              key={`${index}:${item.name}`}
              mark={<MarkEmblem kind={mark?.kind ?? "vendor"} id={mark?.id ?? null} />}
              name={<bdi>{item.name}</bdi>}
              role={t(publicProcessingRoleLabels[item.processingRole])}
              status={<TrustStatus kind="vendor" state={item.status} />}
            />
            );
          })}
        </PublicVendorList>
      </PublicPanel>
    </PublicSection>
  );
}
