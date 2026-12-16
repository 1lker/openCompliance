import { useTranslation } from "react-i18next";
import { translate } from "../../i18n/controlsFrameworks";
import { DateText } from "../DateText";
import { DueText } from "./DueText";
import { StatusMark, type StatusTextSize } from "./StatusMark";

/** How recent a control's evidence is; the server computes it against its clock. */
export type FreshnessState = "current" | "due_soon" | "stale" | "never_provided";

export const FRESHNESS_LABELS: Record<FreshnessState, string> = {
  get current() { return translate("current"); },
  get due_soon() { return translate("dueSoon"); },
  get stale() { return translate("stale"); },
  get never_provided() { return translate("neverProvided"); },
};

/**
 * Evidence freshness as a time state: `Current · collected 3 Dec 2026`,
 * `Due 15 Jan 2027`, `Stale · collected 30 Jun 2026`, `Never provided`.
 */
export function FreshnessText({ state, date, size }: { state: FreshnessState; date: string | null; size?: StatusTextSize }) {
  const { t } = useTranslation("controls-frameworks");
  if (state === "due_soon" || state === "stale") return <DueText date={date} state={state} size={size} />;
  if (state === "current") {
    return (
      <StatusMark
        form="done"
        label={FRESHNESS_LABELS.current}
        detail={date ? <>{t("collected")} <DateText value={date} /></> : undefined}
        size={size}
      />
    );
  }
  return <StatusMark form="plain" icon="oc:evidenceNeverProvided" label={FRESHNESS_LABELS.never_provided} size={size} />;
}
