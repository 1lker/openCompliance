import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import type { ScopeRegisterEntry, ScopeStatus } from "./transport";

const dayFormatter = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

/** A UTC calendar day as plain text, `3 Dec 2026`. */
export function formatScopeDay(value: string) {
  return dayFormatter.format(new Date(`${value}T00:00:00Z`));
}

/** A UTC calendar day as `3 Dec 2026`, keeping the ISO day in `dateTime`. */
export function ScopeDay({ value }: { value: string }) {
  return <time dateTime={value}>{formatScopeDay(value)}</time>;
}

/** The day before an exclusive retirement day: the last day an entry was in scope. */
export function lastInScopeDay(retiredOn: string) {
  const day = new Date(`${retiredOn}T00:00:00Z`);
  day.setUTCDate(day.getUTCDate() - 1);
  return day.toISOString().slice(0, 10);
}

const lifecycle: Record<ScopeStatus, { label: string; icon: IconName }> = {
  pending: { label: "Enters scope", icon: "clock" },
  active: { label: "Active", icon: "check" },
  retiring: { label: "Retires on", icon: "clock" },
  retired: { label: "Retired", icon: "close" },
};

/** Record lifecycle status as a neutral icon and text; dates come from the server's periods. */
export function ScopeLifecycle({ entry }: { entry: Pick<ScopeRegisterEntry, "status" | "inScopeFrom" | "retiredOn"> }) {
  const { label, icon } = lifecycle[entry.status];
  const day = entry.status === "pending" ? entry.inScopeFrom : entry.status === "retiring" ? entry.retiredOn : null;
  return (
    <HStack gap={1} vAlign="start" className="scope-lifecycle">
      <Icon icon={icon} size="xsm" color="inherit" className="scope-lifecycle-icon" />
      <Text type="label">{label}{day && <> <ScopeDay value={day} /></>}</Text>
    </HStack>
  );
}

/** In-scope dates of a period, with the last in-scope day when it is retired; inherits the surrounding text style. */
export function ScopeDates({ from, retiredOn }: { from: string; retiredOn: string | null }) {
  return (
    <span>
      <ScopeDay value={from} />{" – "}{retiredOn ? <ScopeDay value={lastInScopeDay(retiredOn)} /> : "no end date"}
    </span>
  );
}
