import { useTranslation } from "react-i18next";
import { DateText } from "../DateText";
import { DueText } from "./DueText";
import { StatusMark, type StatusTextSize } from "./StatusMark";

/** The state of one evidence item; the server computes it against its clock. */
export type EvidenceItemState = "missing" | "current" | "due_soon" | "stale" | "not_applicable";

/**
 * An evidence item's state as a time state: `Missing` (attention when the item is required),
 * `Current · evidence 3 Dec 2026`, `Due 15 Jan 2027`, `Stale · collected 30 Jun 2026`, `Not applicable`.
 */
export function EvidenceItemStateText({ state, required, evidenceOn, dueOn, size }: {
  state: EvidenceItemState;
  required: boolean;
  evidenceOn: string | null;
  dueOn: string | null;
  size?: StatusTextSize;
}) {
  const { t } = useTranslation("controls-frameworks");
  switch (state) {
    case "missing":
      return required
        ? <StatusMark form="attention" label={t("missing")} size={size} />
        : <StatusMark form="plain" icon="oc:evidenceNeverProvided" label={t("missing")} size={size} />;
    case "current":
      return (
        <StatusMark
          form="done"
          label={t("current")}
          detail={evidenceOn ? <>{t("evidenceText")} <DateText value={evidenceOn} /></> : undefined}
          size={size}
        />
      );
    case "due_soon":
      return dueOn
        ? <DueText date={dueOn} state="due_soon" size={size} />
        : <StatusMark form="progress" label={t("dueSoon")} size={size} />;
    case "stale":
      return evidenceOn
        ? <DueText date={evidenceOn} state="stale" size={size} />
        : <StatusMark form="attention" label={t("stale")} size={size} />;
    case "not_applicable":
      return <StatusMark form="plain" icon="oc:notApplicable" label={t("notApplicableText")} size={size} />;
    default:
      return <StatusMark form="plain" label={t("notAvailable")} size={size} />;
  }
}
