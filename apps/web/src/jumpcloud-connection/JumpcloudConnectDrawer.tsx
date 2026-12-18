import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  isValidJumpcloudId,
  type JumpcloudConnectionDetails,
  type JumpcloudConnectRequest,
} from "./transport";

const idRuleText = () => connectorText("providers.jumpcloud.useLettersNumbersHyphensOrUnderscoresUpTo");

export type ConnectDrawerMode = "connect" | "update";

/**
 * Connects or updates JumpCloud from the server's configured API key file. No API key passes
 * through this form; single-organization administrators leave both optional IDs empty.
 */
export default function JumpcloudConnectDrawer({
  mode,
  current,
  busy,
  error,
  onSave,
  onClose,
}: {
  mode: ConnectDrawerMode;
  current: JumpcloudConnectionDetails | null;
  busy: boolean;
  error: string;
  onSave: (request: JumpcloudConnectRequest) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [initial] = useState(() => ({
    orgId: mode === "update" && current?.sendOrgHeader ? current.orgId : "",
    providerId: mode === "update" ? (current?.providerId ?? "") : "",
  }));
  const [orgId, setOrgId] = useState(initial.orgId);
  const [providerId, setProviderId] = useState(initial.providerId);
  const [touchedOrgId, setTouchedOrgId] = useState(false);
  const [touchedProviderId, setTouchedProviderId] = useState(false);
  const [submitted, setSubmitted] = useState(false);

  const trimmedOrgId = orgId.trim();
  const trimmedProviderId = providerId.trim();
  const orgIdInvalid = trimmedOrgId.length > 0 && !isValidJumpcloudId(trimmedOrgId);
  const providerIdInvalid = trimmedProviderId.length > 0 && !isValidJumpcloudId(trimmedProviderId);
  const showOrgIdError = (submitted || touchedOrgId) && orgIdInvalid;
  const showProviderIdError = (submitted || touchedProviderId) && providerIdInvalid;
  const isDirty = trimmedOrgId !== initial.orgId || trimmedProviderId !== initial.providerId;

  function submit() {
    if (busy) return;
    setSubmitted(true);
    if (orgIdInvalid || providerIdInvalid) return;
    const request: JumpcloudConnectRequest = {
      ...(trimmedOrgId ? { orgId: trimmedOrgId } : {}),
      ...(trimmedProviderId ? { providerId: trimmedProviderId } : {}),
      ...(mode === "update" && current?.schedule
        ? { intervalHours: current.schedule.intervalHours, enabled: current.schedule.enabled }
        : {}),
    };
    onSave(request);
  }

  return (
    <FormDrawer
      isOpen
      title={mode === "update" ? t("providers.jumpcloud.editJumpCloudConnection") : t("providers.jumpcloud.connectJumpCloud")}
      submitLabel={mode === "update" ? t("providers.common.saveConnection") : t("providers.jumpcloud.connectJumpCloud")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      onSubmit={submit}
      onClose={onClose}
    >
      <FormSection title={t("providers.common.connection")} description={t("providers.jumpcloud.usesTheJumpCloudAPIKeyConfiguredOnThis")}>
      <TextInput
        label={t("providers.common.organizationID")}
        isOptional
        labelTooltip={t("providers.jumpcloud.multiTenantMSPAccountsOnlyLeaveEmptyFor")}
        value={orgId}
        onChange={setOrgId}
        onBlur={() => setTouchedOrgId(true)}
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={showOrgIdError ? { type: "error", message: idRuleText() } : undefined}
      />
      <TextInput
        label={t("providers.jumpcloud.providerID")}
        isOptional
        labelTooltip={t("providers.jumpcloud.providerMSPTenantsOnlySoTheAdministratorMFA")}
        value={providerId}
        onChange={setProviderId}
        onBlur={() => setTouchedProviderId(true)}
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={showProviderIdError ? { type: "error", message: idRuleText() } : undefined}
      />
      </FormSection>
    </FormDrawer>
  );
}
