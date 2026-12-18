import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { useActionToast } from "../ui/feedback";
import { SettingRow } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { areaLabel, HIDEABLE_AREAS } from "../workspace-nav";
import { saveWorkspaceAreas, workspaceBrandKeys, type WorkspaceBrand } from "./workspaceBrand";

type Area = (typeof HIDEABLE_AREAS)[number];

/**
 * The areas this workspace uses. An administrator unticks the ones it does not, and they leave every member's menu;
 * their pages and records stay, and ticking an area brings it back.
 */
export function WorkspaceAreasRow({ access, brand }: { access: WorkspaceAccess; brand: WorkspaceBrand }) {
  const { t } = useTranslation("workspace-admin");
  const client = useQueryClient();
  const toast = useActionToast();
  const [open, setOpen] = useState(false);
  const [shown, setShown] = useState<Area[]>([]);
  const saved = HIDEABLE_AREAS.filter((area) => !brand.hiddenAreas.includes(area));
  const hidden = HIDEABLE_AREAS.filter((area) => brand.hiddenAreas.includes(area));
  const save = useMutation({
    mutationFn: () => saveWorkspaceAreas(access, HIDEABLE_AREAS.filter((area) => !shown.includes(area))),
    onSuccess: (next) => {
      client.setQueryData(workspaceBrandKeys.read(access), next);
      setOpen(false);
      toast.done(t("areas.saved"));
    },
  });
  function edit() {
    save.reset();
    setShown(saved);
    setOpen(true);
  }
  return <>
    <SettingRow
      label={t("areas.title")}
      description={hidden.length
        ? t("areas.hidden", { areas: hidden.map(areaLabel).join(", ") })
        : t("areas.hint")}
      value={<Button label={t("areas.edit")} variant="secondary" onClick={edit} />}
    />
    <FormDialog isOpen={open} title={t("areas.title")} cancelLabel={t("cancel")} submitLabel={t("areas.save")}
      isSubmitting={save.isPending} isDirty={shown.join() !== saved.join()}
      onClose={() => setOpen(false)} onSubmit={() => save.mutate()}
      error={save.isError ? t("areas.failed") : undefined}>
      <CheckboxList label={t("areas.listLabel")} description={t("areas.listHint")} isDisabled={save.isPending}
        value={shown}
        onChange={(values) => { save.reset(); setShown(HIDEABLE_AREAS.filter((area) => values.includes(area))); }}>
        {HIDEABLE_AREAS.map((area) => <CheckboxListItem key={area} value={area} label={areaLabel(area)} />)}
      </CheckboxList>
    </FormDialog>
  </>;
}
