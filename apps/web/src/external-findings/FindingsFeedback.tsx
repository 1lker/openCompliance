import { useTranslation } from "react-i18next";
import { PageSkeleton, PeekSkeleton } from "../ui/states/PageSkeleton";

/** Loading skeleton matching the full-width External Findings register layout. */
export function FindingsSkeleton() {
  const { t } = useTranslation("incidents-actions-registers");
  return <PageSkeleton kind="register" label={t("loadingExternalFindings")} rows={3} />;
}

/** Loading skeleton matching the full External Finding record page layout. */
export function FindingRecordSkeleton() {
  const { t } = useTranslation("incidents-actions-registers");
  return <PageSkeleton kind="record" label={t("loadingFindingDetails")} hasOutcome hasTabs />;
}

/** Loading skeleton matching the finding peek drawer body. */
export function FindingPeekSkeleton() {
  const { t } = useTranslation("incidents-actions-registers");
  return <PeekSkeleton label={t("loadingFindingDetails")} />;
}
