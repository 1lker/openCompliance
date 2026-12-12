import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useRef, type ReactNode } from "react";
import { useIsNarrow } from "../ui/breakpoints";

/** The page header's "Import custom pack" button; cancelling the drawer returns focus to it. */
export const IMPORT_PACK_BUTTON_ID = "import-custom-pack";

/** The page header's "Add starter controls" button; cancelling the flow returns focus to it. */
export const ADD_STARTER_CONTROLS_BUTTON_ID = "add-starter-controls";

type Props = {
  /** Asks the screen to open the custom pack import drawer. */
  onImportPack: () => void;
  /** Asks the screen to open the starter controls flow. */
  onAddStarter: () => void;
};

function PackImportAction({ onImportPack, onAddStarter }: Props) {
  const isNarrow = useIsNarrow();
  const packOpener = useRef<HTMLButtonElement>(null);
  const starterOpener = useRef<HTMLButtonElement>(null);
  if (isNarrow) {
    return (
      <>
        <MoreMenu
          label="More framework actions"
          alignment="end"
          items={[{ label: "Import custom pack", onClick: onImportPack }]}
        />
        <Button id={ADD_STARTER_CONTROLS_BUTTON_ID} ref={starterOpener} variant="primary" label="Add starter controls"
          onClick={() => { starterOpener.current?.focus(); onAddStarter(); }} />
      </>
    );
  }
  return (
    <>
      <Button id={IMPORT_PACK_BUTTON_ID} ref={packOpener} variant="secondary" label="Import custom pack"
        onClick={() => { packOpener.current?.focus(); onImportPack(); }} />
      <Button id={ADD_STARTER_CONTROLS_BUTTON_ID} ref={starterOpener} variant="primary" label="Add starter controls"
        onClick={() => { starterOpener.current?.focus(); onAddStarter(); }} />
    </>
  );
}

/** The Frameworks page header's actions: only on the catalogue, never inside a framework or the Applicability statements tab. */
export function frameworkHeaderAction(search: string, props: Props): ReactNode | undefined {
  const params = new URLSearchParams(search);
  if (params.has("pack") || params.get("tab") === "applicability") return undefined;
  return <PackImportAction {...props} />;
}
