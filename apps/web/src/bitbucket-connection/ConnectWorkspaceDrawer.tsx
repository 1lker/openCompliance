import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { DEFAULT_INTERVAL_HOURS, isInterval, MAX_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  isValidEmail,
  isValidWorkspaceSlug,
  type BitbucketConnectRequest,
  type BitbucketConnectionDetails,
} from "./transport";

const intervalRuleText = () => connectorText("providers.common.enterAWholeNumberFrom1To", { v0: MAX_INTERVAL_HOURS });

/**
 * Connects or verifies a Bitbucket Cloud workspace using the scoped API token from the
 * server token file. Never accepts a raw token from the browser.
 */
export function ConnectWorkspaceDrawer({
  existing,
  busy,
  error,
  onConnect,
  onClose,
}: {
  existing: BitbucketConnectionDetails | null;
  busy: boolean;
  error: string;
  onConnect: (input: BitbucketConnectRequest) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const initialWorkspace = existing?.bbWorkspace ?? "";
  const initialEmail = existing?.accountEmail ?? "";
  const initialScheduleEnabled = existing?.scheduleEnabled ?? false;
  const initialInterval = String(existing?.intervalHours ?? DEFAULT_INTERVAL_HOURS);

  const [bbWorkspace, setBbWorkspace] = useState(initialWorkspace);
  const [accountEmail, setAccountEmail] = useState(initialEmail);
  const [scheduleEnabled, setScheduleEnabled] = useState(initialScheduleEnabled);
  const [intervalText, setIntervalText] = useState(initialInterval);
  const [touchedWorkspace, setTouchedWorkspace] = useState(false);
  const [touchedEmail, setTouchedEmail] = useState(false);
  const [touchedInterval, setTouchedInterval] = useState(false);
  const [submitted, setSubmitted] = useState(false);

  const trimmedWorkspace = bbWorkspace.trim();
  const trimmedEmail = accountEmail.trim();
  const parsedInterval = Number(intervalText.trim());
  const intervalValid = !scheduleEnabled || (/^[0-9]+$/.test(intervalText.trim()) && isInterval(parsedInterval));

  const workspaceError = trimmedWorkspace.length === 0
    ? t("providers.bitbucket.enterTheBitbucketCloudWorkspaceSlugOrUUID")
    : !isValidWorkspaceSlug(trimmedWorkspace)
      ? t("providers.bitbucket.useLowercaseLettersDigitsHyphensUnderscoresOrA")
      : undefined;

  const emailError = trimmedEmail.length > 0 && !isValidEmail(trimmedEmail)
    ? t("providers.bitbucket.enterAValidAtlassianAccountEmailAddress")
    : undefined;

  const intervalError = !intervalValid ? intervalRuleText() : undefined;
  const hasValidationError = Boolean(workspaceError || emailError || intervalError);

  const dirty = trimmedWorkspace !== initialWorkspace.trim()
    || trimmedEmail !== initialEmail.trim()
    || scheduleEnabled !== initialScheduleEnabled
    || (scheduleEnabled && intervalText.trim() !== initialInterval.trim());

  const title = existing?.connected
    ? t("providers.bitbucket.editBitbucketCloudConnection")
    : existing
      ? t("providers.bitbucket.reconnectBitbucketCloudWorkspace")
      : t("providers.bitbucket.connectBitbucketCloudWorkspace");

  const submitLabel = existing?.connected
    ? t("providers.bitbucket.saveConnection")
    : existing
      ? t("providers.bitbucket.reconnectWorkspace")
      : t("providers.bitbucket.connectWorkspace");

  function handleSubmit() {
    setSubmitted(true);
    if (busy || hasValidationError) return;
    const payload: BitbucketConnectRequest = {
      bbWorkspace: trimmedWorkspace,
      scheduleEnabled,
      ...(trimmedEmail ? { accountEmail: trimmedEmail } : {}),
      ...(scheduleEnabled ? { intervalHours: parsedInterval } : {}),
    };
    onConnect(payload);
  }

  return (
    <FormDrawer
      isOpen
      title={title}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={dirty}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <FormSection title={t("providers.common.connection")} description={t("providers.bitbucket.verifiesYourServerCredentialAndConnectsThisBitbucket")}>
      <TextInput
        label={t("providers.bitbucket.bitbucketWorkspace")}
        labelTooltip={t("providers.bitbucket.workspaceSlugLowercaseLettersDigitsHyphensOrUnderscores")}
        value={bbWorkspace}
        onChange={setBbWorkspace}
        onBlur={() => setTouchedWorkspace(true)}
        isDisabled={busy}
        status={(submitted || touchedWorkspace) && workspaceError ? { type: "error", message: workspaceError } : undefined}
      />
      <TextInput
        label={t("providers.bitbucket.atlassianAccountEmail")}
        isOptional
        labelTooltip={t("providers.bitbucket.emailForBasicAuthenticationWithAScopedAtlassian")}
        value={accountEmail}
        onChange={setAccountEmail}
        onBlur={() => setTouchedEmail(true)}
        isDisabled={busy}
        status={(submitted || touchedEmail) && emailError ? { type: "error", message: emailError } : undefined}
      />
      </FormSection>
      <FormSection title={t("providers.common.schedule")}>
      <CheckboxInput
        label={t("providers.common.enableScheduledCollection")}
        description={t("providers.bitbucket.automaticallyCollectBitbucketCloudEvidenceOnAFixed")}
        value={scheduleEnabled}
        onChange={setScheduleEnabled}
        isDisabled={busy}
      />
      {scheduleEnabled && (
        <TextInput
          label={t("providers.common.intervalHours")}
          type="text"
          inputMode="numeric"
          labelTooltip={intervalRuleText()}
          value={intervalText}
          onChange={setIntervalText}
          onBlur={() => setTouchedInterval(true)}
          isDisabled={busy}
          status={(submitted || touchedInterval) && intervalError ? { type: "error", message: intervalError } : undefined}
        />
      )}
      </FormSection>
    </FormDrawer>
  );
}
