import { Trans, useTranslation } from "react-i18next";
import { translate } from "../i18n/workspaceAdmin";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { ScopeRegisterEntry } from "./transport";

/** A UTC calendar day as `3 Dec 2026`, keeping the ISO day in `dateTime`. */
export function ScopeDay({ value }: { value: string }) {
  return <DateText value={value} />;
}

/** The day before an exclusive retirement day: the last day an entry was in scope. */
export function lastInScopeDay(retiredOn: string) {
  const day = new Date(`${retiredOn}T00:00:00Z`);
  day.setUTCDate(day.getUTCDate() - 1);
  return day.toISOString().slice(0, 10);
}

/** Record lifecycle; an entry waiting to enter or leave scope names the day. Dates come from the server's periods. */
export function ScopeLifecycle({ entry }: { entry: Pick<ScopeRegisterEntry, "status" | "inScopeFrom" | "retiredOn"> }) {
  const day = entry.status === "pending" ? entry.inScopeFrom : entry.status === "retiring" ? entry.retiredOn : null;
  return <LifecycleText kind="scope" state={entry.status} date={day ?? undefined} />;
}

/** The retirement day of a period that never held a day in scope (retired on or before its first day); otherwise undefined. */
export function neverInScopeRetiredOn(from: string, retiredOn: string | null) {
  return retiredOn !== null && retiredOn <= from ? retiredOn : undefined;
}

/** The periods that held at least one day in scope. */
export function heldPeriods<T extends { inScopeFrom: string; retiredOn: string | null }>(periods: readonly T[]) {
  return periods.filter(({ inScopeFrom, retiredOn }) => !neverInScopeRetiredOn(inScopeFrom, retiredOn));
}

/**
 * An entry none of whose periods held a day in scope, given the day its newest period was retired. Only a surface
 * that holds every period of the entry says this; a line that shows one period says `0 days in scope` for it.
 */
export function NeverInScope({ retiredOn }: { retiredOn: string }) {
  return (
    <>
      <Trans ns="workspace-admin" i18nKey="scope.never" components={{ date: <ScopeDay value={retiredOn} /> }} />
    </>
  );
}

/** In-scope dates of a period, with the last in-scope day when it is retired; inherits the surrounding text style. */
export function ScopeDates({ from, retiredOn }: { from: string; retiredOn: string | null }) {
  const { t } = useTranslation("workspace-admin");
  const never = neverInScopeRetiredOn(from, retiredOn);
  if (never) {
    return (
      <>
        <Trans ns="workspace-admin" i18nKey="scope.zeroDays" components={{ date: <ScopeDay value={never} /> }} />
      </>
    );
  }
  return (
    <>
      <ScopeDay value={from} />{" – "}{retiredOn ? <ScopeDay value={lastInScopeDay(retiredOn)} /> : t("scope.noEnd")}
    </>
  );
}

/** The same in-scope dates as plain text, for an option description or a field message. */
export function scopeDatesText(from: string, retiredOn: string | null) {
  const never = neverInScopeRetiredOn(from, retiredOn);
  if (never) return translate("scope.zeroDaysText", { date: formatDate(never) });
  return translate("scope.range", {
    start: formatDate(from),
    end: retiredOn ? formatDate(lastInScopeDay(retiredOn)) : translate("scope.noEnd"),
  });
}
