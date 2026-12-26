import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { saveOverRead } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { areaLabel, HIDEABLE_AREAS, type HideableArea } from "../workspace-nav";
import { areaUseKeys } from "./areaUse";
import { readWorkspaceBrand, saveWorkspaceAreas, workspaceBrandKeys, type WorkspaceBrand } from "./workspaceBrand";

/**
 * Switches features on or off for everyone in the workspace; `hiddenAreas` is the list as it was read. A screen that
 * says itself what was saved passes `isSaidOnScreen`, so that no toast says it a second time.
 */
export function useAreaSwitch(access: WorkspaceAccess, hiddenAreas: readonly string[], { isSaidOnScreen = false } = {}) {
  const { t, i18n } = useTranslation("workspace-admin");
  const named = (areas: readonly HideableArea[]) => new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(areas.map(areaLabel));
  const client = useQueryClient();
  const toast = useActionToast();
  return useMutation({
    // Only the switched features change: when someone else changed another one since, it is read again and stays.
    mutationFn: (change: { areas: readonly HideableArea[]; shown: boolean }) => saveOverRead<Pick<WorkspaceBrand, "hiddenAreas">, WorkspaceBrand>({
      opened: { hiddenAreas },
      save: (read) => saveWorkspaceAreas(
        access,
        HIDEABLE_AREAS.filter((area) => (change.areas.includes(area) ? !change.shown : read.hiddenAreas.includes(area))),
        read.hiddenAreas,
      ),
      reload: () => readWorkspaceBrand(withRequestTimeout()),
      changesForm: () => false,
    }),
    onSuccess: (next, change) => {
      client.setQueryData(workspaceBrandKeys.read(access), next);
      if (!isSaidOnScreen) toast.done(t(change.shown ? "areas.shown" : "areas.hidden", { area: named(change.areas) }));
    },
    onError: (error, change) => {
      if (apiErrorCode(error) !== "area_in_use") {
        toast.failed(t("areas.failed"));
        return;
      }
      toast.failed(t("areas.inUse", { area: named(change.areas) }));
      void client.invalidateQueries({ queryKey: areaUseKeys.read(access) });
    },
  });
}
