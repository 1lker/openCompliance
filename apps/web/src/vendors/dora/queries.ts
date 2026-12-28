import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../../api";
import { usePackActivation } from "../../framework-packs/queries";
import { reachesSection } from "../../workspace-session/capabilities";
import { vendorKeys } from "../queries";
import { readDoraRegister } from "./transport";

const DORA_FRAMEWORK = "eu-dora";

export const doraRegisterKey = (access: WorkspaceAccess) => [...vendorKeys.all(access), "dora-register"] as const;

export function doraRegisterQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: doraRegisterKey(access),
    queryFn: ({ signal }) => readDoraRegister(access, signal),
  });
}

/** Whether this member keeps the register: the workspace uses DORA and they manage its vendors. */
export function useKeepsDoraRegister(access: WorkspaceAccess): boolean {
  const canManage = reachesSection(access, "manageVendors");
  const packs = usePackActivation(access, { enabled: canManage }).data;
  return canManage && Boolean(packs?.some((pack) => pack.active && pack.framework === DORA_FRAMEWORK));
}
