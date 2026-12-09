import { Button } from "@astryxdesign/core/Button";
import { useRef, type ReactNode } from "react";
import { useActionToast } from "../ui/feedback";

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
  const packOpener = useRef<HTMLButtonElement>(null);
  const starterOpener = useRef<HTMLButtonElement>(null);
  const toast = useActionToast();
  return (
    <>
      <Button id={IMPORT_PACK_BUTTON_ID} ref={packOpener} variant="secondary" label="Import custom pack"
        onClick={() => { packOpener.current?.focus(); toast.clearFailures(); onImportPack(); }} />
      <Button id={ADD_STARTER_CONTROLS_BUTTON_ID} ref={starterOpener} variant="primary" label="Add starter controls"
        onClick={() => { starterOpener.current?.focus(); toast.clearFailures(); onAddStarter(); }} />
    </>
  );
}

/** The Frameworks page header's actions: only on the catalogue, never inside a framework. */
export function frameworkHeaderAction(search: string, props: Props): ReactNode | undefined {
  if (new URLSearchParams(search).has("pack")) return undefined;
  return <PackImportAction {...props} />;
}
