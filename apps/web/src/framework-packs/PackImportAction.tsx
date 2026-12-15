import { Button } from "@astryxdesign/core/Button";
import type { ReactNode } from "react";
import { PageHeaderMenu } from "../ui/PageHeader";

/** The page header's "Import custom pack" button; cancelling the drawer returns focus to it. */
export const IMPORT_PACK_BUTTON_ID = "import-custom-pack";

/** The page header's "Add starter controls" button; cancelling the flow returns focus to it. */
export const ADD_STARTER_CONTROLS_BUTTON_ID = "add-starter-controls";

type Props = {
  /** Asks the screen to open the custom pack import drawer. */
  onImportPack: () => void;
  /** Asks the screen to open the starter controls flow. */
  onAddStarter: () => void;
  /** Below 640 px Import custom pack is the one item of a "More framework actions" menu beside the title. */
  narrow: boolean;
};

/**
 * The Frameworks page header's actions: only on the catalogue, never inside a framework or the Applicability
 * statements tab. They are the header's own shapes (a `PageHeaderMenu` and `Button`s, not a component the header
 * cannot read), so the header places them like every other page: the menu beside the title and the primary under it
 * below 640 px, the secondary and the primary in one row above.
 */
export function frameworkHeaderAction(search: string, { onImportPack, onAddStarter, narrow }: Props): ReactNode | undefined {
  const params = new URLSearchParams(search);
  if (params.has("pack") || params.get("tab") === "applicability") return undefined;
  return (
    <>
      {narrow ? (
        <PageHeaderMenu label="More framework actions" items={[{ label: "Import custom pack", onClick: onImportPack }]} />
      ) : (
        <Button id={IMPORT_PACK_BUTTON_ID} variant="secondary" label="Import custom pack"
          onClick={(event) => { event.currentTarget.focus(); onImportPack(); }} />
      )}
      <Button id={ADD_STARTER_CONTROLS_BUTTON_ID} variant="primary" label="Add starter controls"
        onClick={(event) => { event.currentTarget.focus(); onAddStarter(); }} />
    </>
  );
}
