import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { useCallback, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useActionToast } from "../ui/feedback";
import StarterControlsDrawer from "../starter-controls/StarterControlsDrawer";
import ImportPackDrawer from "./ImportPackDrawer";
import { packHref } from "./pack-display";
import { parsePackKey } from "./transport";
import { isScopeFailure } from "./useFrameworkPacks";

type Props = {
  access: WorkspaceAccess;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
};

function PackImportAction({ access, onNavigateSearch, onAccessChange }: Props) {
  const [open, setOpen] = useState<"pack" | "starter">();
  const packOpener = useRef<HTMLButtonElement>(null);
  const starterOpener = useRef<HTMLButtonElement>(null);
  const toast = useActionToast();
  const onScopeFailure = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    onAccessChange(failure instanceof ApiError ? failure : undefined);
    return true;
  }, [onAccessChange]);
  return (
    <HStack gap={2} wrap="wrap">
      <Button ref={packOpener} variant="secondary" label="Import custom pack" onClick={() => { toast.clearFailures(); setOpen("pack"); }} />
      <Button ref={starterOpener} variant="primary" label="Add starter controls"
        onClick={() => { starterOpener.current?.focus(); toast.clearFailures(); setOpen("starter"); }} />
      <ImportPackDrawer access={access} isOpen={open === "pack"}
        onClose={() => { setOpen(undefined); packOpener.current?.focus(); }}
        onImported={(pack) => { setOpen(undefined); onNavigateSearch(packHref(pack).slice(1)); }}
        onScopeFailure={onScopeFailure} />
      <StarterControlsDrawer access={access} isOpen={open === "starter"}
        onClose={() => { setOpen(undefined); starterOpener.current?.focus(); }}
        onScopeFailure={onScopeFailure} onAccessChange={onAccessChange} />
    </HStack>
  );
}

/** The Frameworks page header's one primary action: only on the catalogue, never inside a framework. */
export function frameworkHeaderAction(search: string, props: Props): ReactNode | undefined {
  if (parsePackKey(new URLSearchParams(search).get("pack"))) return undefined;
  return <PackImportAction {...props} />;
}
