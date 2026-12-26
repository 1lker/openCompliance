import { Button } from "@astryxdesign/core/Button";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { focusPageTitle } from "../ui/overlay/useRestoreOverlayFocus";
import { Notice } from "../ui/states";
import { areaLabel, areaOfView, isAreaOff, type HideableArea, type View } from "../workspace-nav";
import { meets } from "../workspace-session/capabilities";
import { useAreaSwitch } from "./useAreaSwitch";
import { workspaceBrandQuery } from "./workspaceBrand";

/**
 * On a page of an area the workspace switched off, opened from a link: says that it is not in the menu, and an
 * administrator may show it there again. The feature itself goes on, such as a published Trust Center.
 */
export function AreaOffNotice({ access, view }: { access: WorkspaceAccess; view: View }) {
  const brand = useQuery({ ...workspaceBrandQuery(access), meta: { shellBackground: true } }).data;
  const area = areaOfView(view);
  if (!brand || !area || !isAreaOff(access, brand.hiddenAreas, view)) return null;
  return <AreaOff access={access} hiddenAreas={brand.hiddenAreas} area={area} />;
}

function AreaOff({ access, hiddenAreas, area }: { access: WorkspaceAccess; hiddenAreas: readonly string[]; area: HideableArea }) {
  const { t } = useTranslation("workspace-admin");
  const save = useAreaSwitch(access, hiddenAreas);
  return (
    <Notice
      status="info"
      title={t("areas.off", { area: areaLabel(area) })}
      action={meets(access, "workspace_administration:workspace") ? (
        <Button label={t("areas.turnOn")} variant="secondary" isLoading={save.isPending}
          onClick={() => void save.mutateAsync({ areas: [area], shown: true }).then(focusPageTitle, () => undefined)} />
      ) : undefined}
    />
  );
}
