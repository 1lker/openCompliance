import { useTranslation } from "react-i18next";
import { formatCount } from "../format";
import { StatusMark, type StatusTextSize } from "./StatusMark";

/** How many facts a record of a register still lacks; nothing when it lacks none. */
export function MissingFactsText({ count, size }: { count: number; size?: StatusTextSize }) {
  const { t } = useTranslation("dora-register");
  if (count <= 0) return null;
  return <StatusMark form="attention" label={t("factsMissing", { count, value: formatCount(count) })} size={size} />;
}
