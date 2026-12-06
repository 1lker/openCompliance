import { Button } from "@astryxdesign/core/Button";
import { useCallback, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { useActionToast } from "../ui/feedback";
import ImportPackDrawer from "./ImportPackDrawer";
import { packSearch } from "./pack-display";
import { isScopeFailure } from "./useFrameworkPacks";

type Props = {
  access: WorkspaceAccess;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
  /** Asks the screen to open the starter controls flow. */
  onAddStarter: () => void;
};

function PackImportAction({ access, onNavigateSearch, onAccessChange, onAddStarter }: Props) {
  const [packOpen, setPackOpen] = useState(false);
  const packOpener = useRef<HTMLButtonElement>(null);
  const starterOpener = useRef<HTMLButtonElement>(null);
  const toast = useActionToast();
  const narrow = useIsNarrow();
  const onScopeFailure = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    onAccessChange(failure instanceof ApiError ? failure : undefined);
    return true;
  }, [onAccessChange]);
  return (
    <>
      <Button ref={packOpener} variant="secondary" label="Import custom pack" width={narrow ? "100%" : undefined}
        onClick={() => { toast.clearFailures(); setPackOpen(true); }} />
      <Button ref={starterOpener} variant="primary" label="Add starter controls" width={narrow ? "100%" : undefined}
        onClick={() => { starterOpener.current?.focus(); toast.clearFailures(); onAddStarter(); }} />
      <ImportPackDrawer access={access} isOpen={packOpen}
        onClose={() => { setPackOpen(false); packOpener.current?.focus(); }}
        onImported={(pack) => { setPackOpen(false); onNavigateSearch(packSearch(pack)); }}
        onScopeFailure={onScopeFailure} />
    </>
  );
}

/** The Frameworks page header's one primary action: only on the catalogue, never inside a framework. */
export function frameworkHeaderAction(search: string, props: Props): ReactNode | undefined {
  if (new URLSearchParams(search).has("pack")) return undefined;
  return <PackImportAction {...props} />;
}
