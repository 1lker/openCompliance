import type { QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { evidenceRegisterKeys } from "../evidence-register/queries";
import { myWorkKeys } from "../my-work/queries";
import { evidenceRequestKeys } from "./evidenceRequestTransport";

/**
 * Evidence added to a control can cover the period an open evidence request of that control asks for, which closes the
 * request. Reads again what shows it: the control's request details, the evidence register and My work.
 */
export function invalidateRequestsCoveredByEvidence(queryClient: QueryClient, access: WorkspaceAccess, controlIds: Iterable<string>) {
  for (const controlId of controlIds) {
    void queryClient.invalidateQueries({ queryKey: evidenceRequestKeys.control(access, controlId) });
  }
  void queryClient.invalidateQueries({ queryKey: evidenceRegisterKeys.all(access) });
  void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access) });
}
