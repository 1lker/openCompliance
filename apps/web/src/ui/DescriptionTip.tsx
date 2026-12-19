import "./ui.css";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { IconButton } from "@astryxdesign/core/IconButton";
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
export function DescriptionTip({ title, description, inline = false, opensBelow = false }: {
  title: string;
  description: string | number;
  /** Attach to the preceding text without changing its line height. */
  inline?: boolean;
  opensBelow?: boolean;
}) {
  const { t } = useTranslation("shell-home");
  if (opensBelow) {
    return (
      <Tooltip content={description} placement="below" touchTrigger="tap">
        <IconButton icon="info" label={t("descriptionTip.about", { title })} variant="ghost" size="sm" />
      </Tooltip>
    );
  }
  const tip = <InfoTip content={description} label={t("descriptionTip.about", { title })} size="sm" />;
  return inline ? <>{"\u00a0"}<span className="oc-inline-description-tip">{tip}</span></> : tip;
}

/** A description that is not plain help, drawn as before; plain help returns nothing here (it is the title's tip). */
export function visibleDescription(description: ReactNode): ReactNode {
  return isValidElement(description) || (description && !isTipDescription(description)) ? description : null;
}
