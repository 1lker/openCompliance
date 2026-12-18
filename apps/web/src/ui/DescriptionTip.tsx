import { InfoTip } from "@astryxdesign/core/InfoTip";
import { isValidElement, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

/**
 * Whether a title's description is plain help that can wait behind an (i): text only. A description that carries an
 * element (a link, a status, a composed sentence) stays drawn under its title, because a tip cannot hold anything to
 * press and a state must stay in view.
 */
export function isTipDescription(description: ReactNode): description is string | number {
  return (typeof description === "string" && description.trim().length > 0) || typeof description === "number";
}

/**
 * The (i) after a title that shows its help on hover, focus or a tap, instead of a grey sentence under the title
 * (ilker, Dec 2026: no explanatory line under section and field titles). Named "About {title}".
 */
export function DescriptionTip({ title, description }: { title: string; description: string | number }) {
  const { t } = useTranslation("shell-home");
  return <InfoTip content={description} label={t("descriptionTip.about", { title })} size="sm" />;
}

/** A description that is not plain help, drawn as before; plain help returns nothing here (it is the title's tip). */
export function visibleDescription(description: ReactNode): ReactNode {
  return isValidElement(description) || (description && !isTipDescription(description)) ? description : null;
}
