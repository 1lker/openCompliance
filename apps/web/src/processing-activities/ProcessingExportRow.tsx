import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { formatCount } from "../ui/format";
import { InlineFacts, ListRow } from "../ui/layout";
import { processingRoleLabels, type ProcessingActivityExportSummary } from "./types";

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
export function exportTitle(item: Pick<ProcessingActivityExportSummary, "role" | "article">): string {
  return `${processingRoleLabels[item.role]} register, ${item.article}`;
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
  const title = exportTitle(item);
  return (
    <ListRow
      title={title}
      activateHint="download"
      onActivate={onDownload}
      meta={(
        <InlineFacts
          items={[
            item.asOf
              ? <>As of <DateText value={item.asOf} withTime={item.asOf.includes("T")} /></>
              : "Current register",
            `${formatCount(item.activityCount)} ${item.activityCount === 1 ? "activity" : "activities"}`,
            item.format.toUpperCase(),
            <>Saved <DateText value={item.createdAt} /> by {item.createdBy.displayName}</>,
          ]}
        />
      )}
      menu={menu}
    />
  );
}
