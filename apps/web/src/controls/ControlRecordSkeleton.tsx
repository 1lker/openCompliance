import { useTranslation } from "react-i18next";
import { PageSkeleton } from "../ui/states/PageSkeleton";

/**
 * Companion skeleton for the control record page (DESIGN.md pattern 1, gate 11): the record page's shape (header,
 * tab row, the objective line, the sections and the Properties panel beside them in the 1200 px column).
 */
export function ControlRecordSkeleton() {
  const { t } = useTranslation("controls-frameworks");
  return <PageSkeleton kind="record" label={t("loadingControlDetail")} hasOutcome hasTabs />;
}
