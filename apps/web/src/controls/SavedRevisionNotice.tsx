import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { PageFailure } from "../ui/layout";
import type { Control } from "./transport";

/** While a replayed save reads the control's current revision, and when that read failed, with a way to read it again. */
export function SavedRevisionNotice({ receipt, failed, onRetry }: { receipt: Control; failed: boolean; onRetry: () => void }) {
  const { t } = useTranslation("controls-frameworks");
  if (failed) {
    return (
      <PageFailure
        kind="refresh"
        announcement="alert"
        title={t("revision1WasSaved", { value: receipt.revision })}
        description={t("couldNotLoadTheCurrentRevisionRetryTo")}
        onRetry={onRetry}
      />
    );
  }
  return (
    <Banner
      status="info"
      role="status"
      title={t("revision1WasSaved", { value: receipt.revision })}
      description={t("loadingTheCurrentRevision")}
    />
  );
}
