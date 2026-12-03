import { Button } from "@astryxdesign/core/Button";
import { useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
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
  const [open, setOpen] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  return (
    <>
      <Button ref={opener} variant="primary" label="Import custom pack" onClick={() => setOpen(true)} />
      <ImportPackDrawer access={access} isOpen={open}
        onClose={() => { setOpen(false); opener.current?.focus(); }}
        onImported={(pack) => { setOpen(false); onNavigateSearch(packHref(pack).slice(1)); }}
        onScopeFailure={(failure) => {
          if (!isScopeFailure(failure)) return false;
          onAccessChange(failure instanceof ApiError ? failure : undefined);
          return true;
        }} />
    </>
  );
}

/** The Frameworks page header's one primary action: only on the catalogue, never inside a framework. */
export function frameworkHeaderAction(search: string, props: Props): ReactNode | undefined {
  if (parsePackKey(new URLSearchParams(search).get("pack"))) return undefined;
  return <PackImportAction {...props} />;
}
