import { Icon } from "@astryxdesign/core/Icon";
import { formatNumber } from "../i18n";
import "./icons";

/** The full discussion count stays available even in a register's shortest fact slot. */
export function CommentTotal({ total, label }: { total: number; label: string }) {
  return (
    <span role="img" aria-label={label} title={label} className="oc-comment-total">
      <Icon icon="oc:markChat" size="xsm" color="secondary" />
      {formatNumber(total, total >= 10000 ? { notation: "compact", maximumFractionDigits: 0 } : undefined)}
    </span>
  );
}
