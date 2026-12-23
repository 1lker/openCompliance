import { translate } from "../i18n/controlsFrameworks";
import { Button } from "@astryxdesign/core/Button";
import type { ReactNode } from "react";
import { PageHeaderMenu } from "../ui/PageHeader";

/** The page header's "Add starter controls" button; cancelling the flow returns focus to it. */
export const ADD_STARTER_CONTROLS_BUTTON_ID = "add-starter-controls";

/** The header control that opened a framework flow: its own button where it has one, the "..." otherwise. */
export function frameworkActionOpener(buttonId?: string): HTMLElement | null {
  return (buttonId ? document.getElementById(buttonId) : null)
    ?? document.querySelector<HTMLElement>(`.oc-page-header button[aria-label="${translate("moreFrameworkActions")}"]`);
}

type Props = {
  /** Asks the screen to open the custom pack import drawer. */
  onImportPack: () => void;
  /** Asks the screen to open the starter controls flow. */
  onAddStarter: () => void;
  /** Below 640 px both actions are items of a "More framework actions" menu beside the title. */
  narrow: boolean;
};

/**
 * The Frameworks page header's actions: only on the catalogue, never inside a framework or the Applicability
 * statements tab. They are the header's own shapes (a `PageHeaderMenu` and `Button`s, not a component the header
 * cannot read). From 640 px up the primary stands alone beside a "..." that holds the import. Below 640 px both go into the "..."
 * beside the title, so the header stays one line tall like the Applicability statements tab's (title and New
 * statement) and the area tabs do not jump when the reader switches between them.
 */
export function frameworkHeaderAction(search: string, { onImportPack, onAddStarter, narrow }: Props): ReactNode | undefined {
  const params = new URLSearchParams(search);
  if (params.has("pack") || params.get("tab") === "applicability") return undefined;
  if (narrow) {
    return (
      <PageHeaderMenu label={translate("moreFrameworkActions")} items={[
        { label: translate("addStarterControls"), onClick: onAddStarter },
        { label: translate("importCustomPack"), onClick: onImportPack },
      ]} />
    );
  }
  return (
    <>
      <PageHeaderMenu label={translate("moreFrameworkActions")} items={[
        { label: translate("importCustomPack"), onClick: onImportPack },
      ]} />
      <Button data-create-action="true" id={ADD_STARTER_CONTROLS_BUTTON_ID} variant="primary" label={translate("addStarterControls")}
        onClick={(event) => { event.currentTarget.focus(); onAddStarter(); }} />
    </>
  );
}
