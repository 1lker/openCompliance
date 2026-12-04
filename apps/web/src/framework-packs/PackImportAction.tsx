import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { useCallback, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { starterSearch } from "../starter-controls/starterRoute";
import { useActionToast } from "../ui/feedback";
import ImportPackDrawer from "./ImportPackDrawer";
import { packSearch } from "./pack-display";
import { parsePackKey } from "./transport";
import { isScopeFailure } from "./useFrameworkPacks";

type Props = {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** The header button that opens the starter controls flow; the flow itself is open while the URL names a step. */
export const STARTER_CONTROLS_BUTTON_ID = "add-starter-controls";

function PackImportAction({ access, search, onNavigateSearch, onAccessChange }: Props) {
  const [packOpen, setPackOpen] = useState(false);
  const packOpener = useRef<HTMLButtonElement>(null);
  const toast = useActionToast();
  const onScopeFailure = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    onAccessChange(failure instanceof ApiError ? failure : undefined);
    return true;
  }, [onAccessChange]);
  return (
    <HStack gap={2} wrap="wrap">
      <Button ref={packOpener} variant="secondary" label="Import custom pack" onClick={() => { toast.clearFailures(); setPackOpen(true); }} />
      <Button id={STARTER_CONTROLS_BUTTON_ID} variant="primary" label="Add starter controls"
        onClick={() => { toast.clearFailures(); onNavigateSearch(starterSearch(search, "frameworks"), { replace: true }); }} />
      <ImportPackDrawer access={access} isOpen={packOpen}
        onClose={() => { setPackOpen(false); packOpener.current?.focus(); }}
        onImported={(pack) => { setPackOpen(false); onNavigateSearch(packSearch(pack)); }}
        onScopeFailure={onScopeFailure} />
    </HStack>
  );
}

/** The Frameworks page header's one primary action: only on the catalogue, never inside a framework. */
export function frameworkHeaderAction(search: string, props: Omit<Props, "search">): ReactNode | undefined {
  if (parsePackKey(new URLSearchParams(search).get("pack"))) return undefined;
  return <PackImportAction {...props} search={search} />;
}
