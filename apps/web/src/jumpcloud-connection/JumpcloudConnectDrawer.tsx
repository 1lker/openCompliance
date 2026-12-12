import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  isValidJumpcloudId,
  type JumpcloudConnectionDetails,
  type JumpcloudConnectRequest,
} from "./transport";

const ID_RULE = "Use letters, numbers, hyphens or underscores, up to 128 characters.";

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
      title={mode === "update" ? "Edit JumpCloud connection" : "Connect JumpCloud"}
      subtitle="Uses the JumpCloud API key configured on this server. Single-organization administrators can leave both IDs empty."
      submitLabel={mode === "update" ? "Save connection" : "Connect JumpCloud"}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      onSubmit={submit}
      onClose={onClose}
    >
      <TextInput
        label="Organization ID"
        isOptional
        description="Multi-tenant (MSP) accounts only. Leave empty for a single-organization account."
        value={orgId}
        onChange={setOrgId}
        onBlur={() => setTouchedOrgId(true)}
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={showOrgIdError ? { type: "error", message: ID_RULE } : undefined}
      />
      <TextInput
        label="Provider ID"
        isOptional
        description="Provider (MSP) tenants only, so the administrator MFA check can list every provider administrator."
        value={providerId}
        onChange={setProviderId}
        onBlur={() => setTouchedProviderId(true)}
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={showProviderIdError ? { type: "error", message: ID_RULE } : undefined}
      />
    </FormDrawer>
  );
}
