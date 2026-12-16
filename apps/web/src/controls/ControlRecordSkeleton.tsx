import { useTranslation } from "react-i18next";
import { PageSkeleton } from "../ui/states/PageSkeleton";

/**
 * Companion skeleton for the control record page (DESIGN.md pattern 1, gate 11):
 * mirrors the breadcrumb, page header, facts strip, tab bar and active tab section inside the 960 px column.
 */
export function ControlRecordSkeleton() {
  const { t } = useTranslation("controls-frameworks");
  return <PageSkeleton kind="record" label={t("loadingControlDetail")} hideHeader />;
}
