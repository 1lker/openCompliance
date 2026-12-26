import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { SettingsGroup } from "../ui/layout";
import { ToggleRow, ToggleRows } from "../ui/layout/SettingRow";
import { areaLabel, HIDEABLE_AREAS } from "../workspace-nav";
import { useAreaSwitch } from "./useAreaSwitch";
import type { WorkspaceBrand } from "./workspaceBrand";

/**
 * The optional areas, one switch each, all on until an administrator turns one off. An area that is off leaves every
 * member's menu; its pages and records stay, and turning it on brings it back. A switch saves as it changes.
 */
export function WorkspaceAreas({ access, brand }: { access: WorkspaceAccess; brand: WorkspaceBrand }) {
  const { t } = useTranslation("workspace-admin");
  const save = useAreaSwitch(access, brand);
  return (
    <SettingsGroup title={t("areas.title")} description={t("areas.hint")}>
      <ToggleRows aria-label={t("areas.title")}>
        {HIDEABLE_AREAS.map((area) => (
          <ToggleRow
            key={area}
            title={areaLabel(area)}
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
