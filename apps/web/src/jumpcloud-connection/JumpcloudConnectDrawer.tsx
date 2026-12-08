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

  const trimmedOrgId = orgId.trim();
  const trimmedProviderId = providerId.trim();
  const orgIdInvalid = trimmedOrgId.length > 0 && !isValidJumpcloudId(trimmedOrgId);
  const providerIdInvalid = trimmedProviderId.length > 0 && !isValidJumpcloudId(trimmedProviderId);
  const disabledReason = orgIdInvalid || providerIdInvalid ? ID_RULE : undefined;
  const isDirty = trimmedOrgId !== initial.orgId || trimmedProviderId !== initial.providerId;

  function submit() {
    if (busy || disabledReason) return;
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
      title={mode === "update" ? "Update JumpCloud connection" : "Connect JumpCloud"}
      subtitle="Reads the API key from OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE on the server and seals it at rest. Single-organization administrators can leave both IDs empty."
      submitLabel={mode === "update" ? "Save connection" : "Connect JumpCloud"}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={submit}
      onClose={onClose}
    >
      <TextInput
        label="Organization ID"
        isOptional
        description="Multi-tenant (MSP) administrators only: sent in the x-org-id header. Leave empty for a single-organization administrator."
        value={orgId}
        onChange={setOrgId}
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={orgIdInvalid ? { type: "error", message: ID_RULE } : undefined}
      />
      <TextInput
        label="Provider ID"
        isOptional
        description="Provider (MSP) tenants only: lets the administrator MFA check list every provider administrator."
        value={providerId}
        onChange={setProviderId}
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={providerIdInvalid ? { type: "error", message: ID_RULE } : undefined}
      />
    </FormDrawer>
  );
}
