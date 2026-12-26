import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { saveOverRead } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { areaLabel, HIDEABLE_AREAS, type HideableArea } from "../workspace-nav";
import { readWorkspaceBrand, saveWorkspaceAreas, workspaceBrandKeys, type WorkspaceBrand } from "./workspaceBrand";

/** Switches one optional area on or off for everyone in the workspace. */
export function useAreaSwitch(access: WorkspaceAccess, brand: WorkspaceBrand) {
  const { t } = useTranslation("workspace-admin");
  const client = useQueryClient();
  const toast = useActionToast();
  return useMutation({
    // Only the switched area changes: when someone else changed another one since, it is read again and stays.
    mutationFn: (change: { area: HideableArea; shown: boolean }) => saveOverRead({
      opened: brand,
      save: ({ hiddenAreas }) => saveWorkspaceAreas(
        access,
        HIDEABLE_AREAS.filter((area) => (area === change.area ? !change.shown : hiddenAreas.includes(area))),
        hiddenAreas,
      ),
      reload: () => readWorkspaceBrand(withRequestTimeout()),
      changesForm: () => false,
    }),
    onSuccess: (next, change) => {
      client.setQueryData(workspaceBrandKeys.read(access), next);
      toast.done(t(change.shown ? "areas.shown" : "areas.hidden", { area: areaLabel(change.area) }));
    },
    onError: () => toast.failed(t("areas.failed")),
  });
}
