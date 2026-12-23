import { useTranslation } from "react-i18next";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { providerDisplay } from "../connectors/providerDisplay";
import { workspaceHref } from "../routes/paths";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { ActionLink } from "../ui/layout/ActionLink";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { choosePeopleSource, SOURCE_PROVIDERS, type PeopleSource, type SourceProvider } from "./sourceTransport";

const HR = "hr";

/**
 * DESIGN.md pattern 3 (form drawer): which one system the people list comes from. Each identity provider says whether
 * it is connected and which read permission its list uses.
 */
export default function ChooseSourceDrawer({
  access,
  data,
  onClose,
  onChosen,
  onScopeError,
}: {
  access: WorkspaceAccess;
  data: PeopleSource;
  onClose: () => void;
  onChosen: (next: PeopleSource) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const current = data.source?.provider ?? HR;
  const [choice, setChoice] = useState<SourceProvider | typeof HR>(current);
  const hrNames = data.hrSystems.map((system) => providerDisplay[system].label).join(", ");
  const saving = useMutation({
    mutationFn: () => choosePeopleSource(access, choice === HR ? null : choice, withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS)),
    onSuccess: onChosen,
    onError: (failure) => {
      if (failure instanceof ControlScopeError || isAuthError(failure)) onScopeError(failure);
    },
  });
  const nothingToChoose = data.options.every((option) => !option.connected);

  return (
    <FormDrawer
      title={t("source.whereFrom")}
      onClose={onClose}
      onSubmit={() => saving.mutate()}
      submitLabel={t("source.useThis")}
      isSubmitting={saving.isPending}
      disabledReason={choice === current ? t("common:field.changeToSave") : undefined}
      isDirty={choice !== current}
      error={saving.isError
        ? apiErrorCode(saving.error) === "people_source_not_connected"
          ? t("source.optionNotConnected")
          : apiErrorCode(saving.error) === "collection_paused" ? t("source.paused") : t("source.couldNotChange")
        : undefined}
    >
      <RadioList label={t("source.source")} value={choice} isDisabled={saving.isPending}
        onChange={(value) => setChoice(SOURCE_PROVIDERS.find((provider) => provider === value) ?? HR)}>
        <RadioListItem value={HR} label={t("source.hrSystems")} align="first-line"
          description={hrNames || t("source.noHrSystem")} />
        {data.options.map((option) => (
          <RadioListItem key={option.provider} value={option.provider} label={providerDisplay[option.provider].label} align="first-line"
            isDisabled={!option.connected}
            description={option.connected ? t("source.permission", { permission: option.permission }) : t("source.optionNotConnected")} />
        ))}
      </RadioList>
      {choice !== HR && choice !== current && <Text color="secondary">{t("source.whatChanges")}</Text>}
      {(nothingToChoose || !hrNames) && (
        <ActionLink isFlush href={workspaceHref("connectors")} label={t("source.openConnectors")} />
      )}
    </FormDrawer>
  );
}
