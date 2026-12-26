import { useTranslation } from "react-i18next";
import { formatDate as formatParts } from "../i18n";
import { FilterSelector } from "../ui/layout";

const NOW = "now";
const MONTHS_IN_YEAR = 12;

/** A month such as `2026-05` in words: `May 2026`. */
export function monthText(month: string): string {
  return formatParts(new Date(`${month}-01T00:00:00Z`), { month: "long", year: "numeric", timeZone: "UTC" });
}

/** The months from the one of `since` to this one in UTC, as the server counts them, the latest first. */
function monthsSince(since: string): string[] {
  const now = new Date();
  const first = new Date(since);
  const count = (now.getUTCFullYear() - first.getUTCFullYear()) * MONTHS_IN_YEAR + now.getUTCMonth() - first.getUTCMonth() + 1;
  return Array.from({ length: Math.max(0, count) }, (_, back) =>
    new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - back, 1)).toISOString().slice(0, "2026-05".length));
}

/** Which time the Accounts tab is about: now, or a month since the first read that is kept. */
export function MonthSelector({ month, since, onChange }: {
  month: string | null;
  since: string | null;
  onChange: (month: string | null) => void;
}) {
  const { t } = useTranslation("people");
  const known = since ? monthsSince(since) : [];
  const months = month && !known.includes(month) ? [...known, month] : known;
  return (
    <FilterSelector
      label={t("accountHistory.time")}
      isLabelHidden
      showsRestingOption
      options={[{ value: NOW, label: t("accountHistory.now") }, ...months.map((value) => ({ value, label: monthText(value) }))]}
      value={month ?? NOW}
      defaultValue={NOW}
      onChange={(value) => onChange(value === NOW ? null : value)}
    />
  );
}
