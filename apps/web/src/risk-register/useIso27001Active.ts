import type { WorkspaceAccess } from "../api";
import { usePackActivation } from "../framework-packs/queries";

/**
 * Whether ISO/IEC 27001 is an active framework here, read from the packs list the shell already loads. While the list
 * is loading or could not be read the answer is `true`, so Annex A fields never vanish on a slow or failed read.
 */
export function useIso27001Active(access: WorkspaceAccess): boolean {
  const packs = usePackActivation(access);
  if (!packs.data) return true;
  return packs.data.some((pack) => pack.framework === "iso-iec-27001" && pack.active);
}
