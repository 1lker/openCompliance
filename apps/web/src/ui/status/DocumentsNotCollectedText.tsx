import { useTranslation } from "react-i18next";
import { formatCount } from "../../ui/format";
import { StatusMark, type StatusTextSize } from "./StatusMark";

/** A control's required evidence documents that are missing or stale; nothing when every one is collected. */
export function DocumentsNotCollectedText({ count, size }: { count: number; size?: StatusTextSize }) {
  const { t } = useTranslation("controls-frameworks");
  if (count <= 0) return null;
  return <StatusMark form="attention" label={t("documentsMissing", { count, value: formatCount(count) })} size={size} />;
}
