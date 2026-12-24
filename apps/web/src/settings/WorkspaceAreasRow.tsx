import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { saveOverRead } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { SettingsGroup } from "../ui/layout";
import { ToggleRow, ToggleRows } from "../ui/layout/SettingRow";
import { HIDEABLE_AREAS, views } from "../workspace-nav";
import { readWorkspaceBrand, saveWorkspaceAreas, workspaceBrandKeys, type WorkspaceBrand } from "./workspaceBrand";

type Area = (typeof HIDEABLE_AREAS)[number];

/**
 * The optional areas, one switch each, all on until an administrator turns one off. An area that is off leaves every
 * member's menu; its pages and records stay, and turning it on brings it back. A switch saves as it changes.
 */
export function WorkspaceAreas({ access, brand }: { access: WorkspaceAccess; brand: WorkspaceBrand }) {
  const { t } = useTranslation("workspace-admin");
  const client = useQueryClient();
  const toast = useActionToast();
  const save = useMutation({
    // Only the switched area changes: when someone else changed another one since, it is read again and stays.
    mutationFn: (change: { area: Area; shown: boolean }) => saveOverRead({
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
      toast.done(t(change.shown ? "areas.shown" : "areas.hidden", { area: views[change.area].label }));
    },
    onError: () => toast.failed(t("areas.failed")),
  });
  return (
    <SettingsGroup title={t("areas.title")} description={t("areas.hint")}>
      <ToggleRows aria-label={t("areas.title")}>
        {HIDEABLE_AREAS.map((area) => (
          <ToggleRow
            key={area}
            title={views[area].label}
            description={t(`areas.about.${area}`)}
            checked={save.isPending && save.variables.area === area
              ? save.variables.shown
              : !brand.hiddenAreas.includes(area)}
            // One write at a time: each sends the whole list, so a second change waits for the first to answer.
            onChange={(shown) => { if (!save.isPending) save.mutate({ area, shown }); }}
          />
        ))}
      </ToggleRows>
    </SettingsGroup>
  );
}
