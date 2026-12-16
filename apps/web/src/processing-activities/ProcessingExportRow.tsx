import type { ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { translate } from "../i18n/privacy";
import { DateText } from "../ui/DateText";
import { InlineFacts, ListRow } from "../ui/layout";
import { exportFormatKeys, processingRoleKeys, type ProcessingActivityExportSummary } from "./types";

/** Hands a downloaded export to the browser as a file. */
export function saveExportFile(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
  }
}

/** What a saved export is called in a list and in a sentence: the register view and the article it answers. */
export function exportTitle(item: Pick<ProcessingActivityExportSummary, "role">): string {
  return translate("processing.registerTitle", {
    role: translate(processingRoleKeys[item.role]),
    article: translate(`processing.registerArticle.${item.role}`),
  });
}

/**
 * One saved records-of-processing export: the register view it holds, the day it describes, its format and who
 * saved it. The row downloads the file; `menu` carries any other action.
 */
export function ProcessingExportRow({ item, onDownload, menu }: {
  item: ProcessingActivityExportSummary;
  onDownload: () => void;
  menu?: ReactNode;
}) {
  const { t } = useTranslation("privacy");
  const title = exportTitle(item);
  return (
    <ListRow
      title={title}
      activateHint={t("processing.download")}
      onActivate={onDownload}
      meta={(
        <InlineFacts
          items={[
            item.asOf
              ? <Trans
                  ns="privacy"
                  i18nKey="processing.asOfDateSummary"
                  components={{ date: <DateText value={item.asOf} withTime={item.asOf.includes("T")} /> }}
                />
              : t("processing.currentRegister"),
            t("processing.activityCount", { count: item.activityCount, number: formatNumber(item.activityCount) }),
            t(exportFormatKeys[item.format]),
            <Trans
              ns="privacy"
              i18nKey="processing.savedBy"
              components={{ when: <DateText value={item.createdAt} />, who: <>{item.createdBy.displayName}</> }}
            />,
          ]}
        />
      )}
      menu={menu}
    />
  );
}
