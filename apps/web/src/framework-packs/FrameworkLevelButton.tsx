import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { formatInlineCount } from "../i18n/controlsFrameworks";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { frameworkLevelName } from "./frameworkLevel";
import { chooseLevel, type FrameworkLevels, type PackKey } from "./transport";

/** The choice that counts every requirement: never a level's own mark. */
const EVERY_REQUIREMENT = "@every";
/** The one value of the choice that adds the privacy baseline. */
const PRIVACY = "privacy";

type Props = {
  access: WorkspaceAccess;
  pack: PackKey;
  levels: FrameworkLevels;
  /** The framework's requirements and figure are read again. */
  onChosen: () => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Chooses the level of the framework the workspace works towards; only its requirements count then. */
export function FrameworkLevelButton(props: Props) {
  const { t } = useTranslation("controls-frameworks");
  const [isOpen, setOpen] = useState(false);
  return (
    <>
      <Button label={t(props.levels.chosen ? "frameworkLevel.change" : "frameworkLevel.choose")} variant="secondary" onClick={() => setOpen(true)} />
      <OverlayPresence value={isOpen || null}>
        <LevelDialog {...props} onClose={() => setOpen(false)} />
      </OverlayPresence>
    </>
  );
}

function LevelDialog({ access, pack, levels, onChosen, onAccessChange, onClose }: Props & { onClose: () => void }) {
  const { t } = useTranslation("controls-frameworks");
  const toast = useActionToast();
  const [level, setLevel] = useState(levels.chosen?.level ?? EVERY_REQUIREMENT);
  const [isPrivacyAdded, setPrivacyAdded] = useState(levels.chosen?.withPrivacy ?? false);
  const chosen = levels.options.find((option) => option.level === level);
  const offersPrivacy = levels.options.some((option) => option.withPrivacyCount !== undefined);
  const withPrivacy = isPrivacyAdded && chosen?.withPrivacyCount !== undefined;
  const saving = useMutation({
    mutationFn: () => chooseLevel(access, pack, chosen ? { level: chosen.level, withPrivacy } : null),
    onSuccess: () => {
      onChosen();
      onClose();
      toast.done(t("frameworkLevel.saved"));
    },
    onError: (failure) => {
      if (isAuthError(failure)) onAccessChange(failure as ApiError);
    },
  });
  const hasPackChanged = ["pack_superseded", "pack_inactive"].includes(apiErrorCode(saving.error) ?? "");
  const withCount = (name: string, count: number) => `${name} · ${t("recordRequirements", { value: formatInlineCount(count) })}`;
  return (
    <FormDialog
      title={t("frameworkLevel.title")}
      onClose={onClose}
      onSubmit={() => saving.mutate()}
      submitLabel={t("frameworkLevel.save")}
      isSubmitting={saving.isPending}
      isDirty={level !== (levels.chosen?.level ?? EVERY_REQUIREMENT) || withPrivacy !== (levels.chosen?.withPrivacy ?? false)}
      error={saving.isError ? t(hasPackChanged ? "requirementApplicability.packChanged" : "frameworkLevel.couldNotSave") : undefined}
    >
      <Text color="secondary">{t("frameworkLevel.effect")}</Text>
      <RadioList label={t("level")} isLabelHidden value={level} isDisabled={saving.isPending} onChange={setLevel}>
        {[
          <RadioListItem key={EVERY_REQUIREMENT} value={EVERY_REQUIREMENT} label={t("frameworkLevel.every", { value: formatInlineCount(levels.requirementCount) })} />,
          ...levels.options.map((option) => (
            <RadioListItem
              key={option.level}
              value={option.level}
              label={withCount(
                frameworkLevelName({ level: option.level }),
                (isPrivacyAdded ? option.withPrivacyCount : undefined) ?? option.requirementCount,
              )}
            />
          )),
        ]}
      </RadioList>
      {offersPrivacy && (
        <CheckboxList label={t("privacy")} isLabelHidden value={withPrivacy ? [PRIVACY] : []} isDisabled={!chosen || saving.isPending}
          onChange={(values) => setPrivacyAdded(values.includes(PRIVACY))}>
          <CheckboxListItem value={PRIVACY} label={t("frameworkLevel.addPrivacy")} />
        </CheckboxList>
      )}
    </FormDialog>
  );
}
