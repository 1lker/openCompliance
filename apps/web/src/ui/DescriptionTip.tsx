import "./ui.css";
import { useTooltip } from "@astryxdesign/core/Tooltip";
import { Text } from "@astryxdesign/core/Text";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Icon } from "@astryxdesign/core/Icon";
import { InfoTip } from "@astryxdesign/core/InfoTip";
import { useId, useState, isValidElement, type ReactNode } from "react";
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
  if (opensBelow) return <DetailTip label={t("descriptionTip.about", { title })} description={description} />;
  const tip = <InfoTip content={description} label={t("descriptionTip.about", { title })} size="sm" />;
  return inline ? <>{"\u00a0"}<span className="oc-inline-description-tip">{tip}</span></> : tip;
}

/** A description that is not plain help, drawn as before; plain help returns nothing here (it is the title's tip). */
export function visibleDescription(description: ReactNode): ReactNode {
  return isValidElement(description) || (description && !isTipDescription(description)) ? description : null;
}

/** A labelled control with the same help on tap, focus and hover. */
export function DetailTip({ label, description, icon }: { label: string; description: string | number; icon?: ReactNode }) {
  const [pinned, setPinned] = useState(false);
  const tip = useTooltip({ placement: "below", onHide: () => setPinned(false) });
  return (
    <>
      <IconButton
        ref={tip.ref}
        className="oc-help-trigger"
        icon={icon ?? <Icon icon="info" size="sm" />}
        label={label}
        aria-describedby={tip.describedBy}
        aria-controls={tip.describedBy}
        aria-expanded={pinned}
        variant="ghost"
        size="sm"
        onClick={() => {
          if (pinned) tip.hide();
          else tip.show();
          setPinned(!pinned);
        }}
      />
      {tip.renderTooltip(description)}
    </>
  );
}

/** The page notice participates in layout so help never obscures the first row. */
export function usePageHelp(title: string, description: string) {
  const { t } = useTranslation("shell-home");
  const id = useId();
  const [open, setOpen] = useState(false);
  return {
    trigger: (
      <IconButton
        className="oc-help-trigger"
        icon={<Icon icon="info" size="sm" />}
        label={t("descriptionTip.about", { title })}
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        variant="ghost"
        size="sm"
        onClick={() => setOpen(!open)}
        onKeyDown={(event) => {
          if (open && event.key === "Escape") {
            event.preventDefault();
            setOpen(false);
          }
        }}
      />
    ),
    notice: open ? <Text id={id} color="secondary">{description}</Text> : null,
  };
}
