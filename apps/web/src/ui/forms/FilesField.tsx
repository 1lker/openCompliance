import type { InputStatus } from "@astryxdesign/core/Field";
import { FileInput } from "@astryxdesign/core/FileInput";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { formatCount } from "../format";
import "./fields.css";

/**
 * A form field for choosing several files, filled like the other form fields (`fields.css`). Once files are chosen it
 * reads how many (`3 files`), and the form lists them by name under it. Astryx's `FileInput` shows the name of each file
 * it holds, so the field holds one empty file named by the count; choosing or clearing passes the real files on.
 */
export function FilesField({
  label,
  labelTooltip,
  accept,
  files,
  status,
  isDisabled,
  onChange,
}: {
  label: string;
  labelTooltip?: string;
  /** Accepted file types, in the HTML `accept` format. */
  accept?: string;
  files: readonly File[];
  status?: InputStatus;
  isDisabled?: boolean;
  onChange: (files: File[]) => void;
}) {
  const { t } = useTranslation("common");
  const count = useMemo(
    () => (files.length === 0 ? [] : [new File([], t("files.count", { count: files.length, value: formatCount(files.length) }))]),
    [files, t],
  );
  return (
    <FileInput
      label={label}
      labelTooltip={labelTooltip}
      accept={accept}
      isMultiple
      value={count}
      status={status}
      isDisabled={isDisabled}
      onChange={(chosen) => onChange(chosen === null ? [] : Array.isArray(chosen) ? chosen : [chosen])}
    />
  );
}
