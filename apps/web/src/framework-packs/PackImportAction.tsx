import { translate } from "../i18n/controlsFrameworks";
import { Button } from "@astryxdesign/core/Button";
import type { ReactNode } from "react";
import { PageHeaderMenu } from "../ui/PageHeader";

/** The page header's "Import custom pack" button; cancelling the drawer returns focus to it. */
export const IMPORT_PACK_BUTTON_ID = "import-custom-pack";

/** The page header's "Add starter controls" button; cancelling the flow returns focus to it. */
export const ADD_STARTER_CONTROLS_BUTTON_ID = "add-starter-controls";

/** Below 640 px the header's "..." holds both actions; closing either flow returns focus to it. */


/** The header control that opened a framework flow: its button from 640 px up, the "..." below. */
export function frameworkActionOpener(buttonId: string): HTMLElement | null {
  return document.getElementById(buttonId)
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
 * cannot read). From 640 px up the secondary and the primary share the title line. Below 640 px both go into one "..."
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
      <Button id={IMPORT_PACK_BUTTON_ID} variant="secondary" label={translate("importCustomPack")}
        onClick={(event) => { event.currentTarget.focus(); onImportPack(); }} />
      <Button data-create-action="true" id={ADD_STARTER_CONTROLS_BUTTON_ID} variant="primary" label={translate("addStarterControls")}
        onClick={(event) => { event.currentTarget.focus(); onAddStarter(); }} />
    </>
  );
}
