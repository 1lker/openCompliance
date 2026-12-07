import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { isRenderPlan, isValidRenderIdentifier, PLAN_OPTIONS } from "./rules";
import type { RenderConnectionDetails, RenderConnectRequest, RenderPlan } from "./transport";

const INVALID_ID_MESSAGE = "Use 1 to 128 visible ASCII characters with no spaces or slashes.";

type ConnectDraft = {
  plan: RenderPlan;
  ownerId: string;
  orgId: string;
};

function draftFromDetails(details: RenderConnectionDetails | null): ConnectDraft {
  return {
    plan: details?.plan ?? "unknown",
    ownerId: details?.targetId ?? "",
    orgId: details?.orgId ?? "",
  };
}

/**
 * Form drawer for connecting a Render workspace or updating its plan, workspace ID, and optional
 * organization audit ID (DESIGN.md 1.6). Credentials are never entered here: the server reads them
 * from its configured secret files.
 */
export function ConnectRenderDrawer({
  isOpen,
  details,
  busy,
  error,
  onSave,
  onClose,
}: {
  isOpen: boolean;
  /** Present when updating an existing connection; null when connecting fresh or reconnecting. */
  details: RenderConnectionDetails | null;
  busy: boolean;
  error: string;
  onSave: (request: RenderConnectRequest) => void;
  onClose: () => void;
}) {
  const [baseline, setBaseline] = useState<ConnectDraft>(() => draftFromDetails(details));
  const [plan, setPlan] = useState<RenderPlan>(baseline.plan);
  const [ownerId, setOwnerId] = useState(baseline.ownerId);
  const [orgId, setOrgId] = useState(baseline.orgId);
  const wasOpen = useRef(false);

  useEffect(() => {
    const opened = isOpen && !wasOpen.current;
    wasOpen.current = isOpen;
    if (!opened) return;
    const next = draftFromDetails(details);
    setBaseline(next);
    setPlan(next.plan);
    setOwnerId(next.ownerId);
    setOrgId(next.orgId);
  }, [isOpen, details]);

  const trimmedOwnerId = ownerId.trim();
  const trimmedOrgId = orgId.trim();
  const ownerIdInvalid = trimmedOwnerId !== "" && !isValidRenderIdentifier(trimmedOwnerId);
  const orgIdInvalid = trimmedOrgId !== "" && !isValidRenderIdentifier(trimmedOrgId);
  const disabledReason = ownerIdInvalid
    ? "Enter a valid Render workspace ID or leave it empty."
    : orgIdInvalid
      ? "Enter a valid Render organization ID or leave it empty."
      : undefined;

  const isDirty = plan !== baseline.plan
    || trimmedOwnerId !== baseline.ownerId
    || trimmedOrgId !== baseline.orgId;

  function submit() {
    if (busy || disabledReason) return;
    const request: RenderConnectRequest = {
      plan,
      ...(trimmedOwnerId ? { ownerId: trimmedOwnerId } : {}),
      ...(trimmedOrgId ? { orgId: trimmedOrgId } : {}),
      ...(details ? { parameters: details.parameters } : {}),
    };
    onSave(request);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={details ? "Edit Render connection" : "Connect Render"}
      subtitle="Verifies the read-only Render API key file configured on the server and seals it for this workspace."
      submitLabel={details ? "Save connection" : "Connect Render"}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      disabledReason={disabledReason}
      onSubmit={submit}
      onClose={onClose}
    >
      <Selector
        label="Workspace plan"
        description="Render's API does not report billing tiers. Declaring your plan lets plan-gated tests evaluate accurately."
        value={plan}
        options={PLAN_OPTIONS}
        isOptional
        isDisabled={busy}
        onChange={(value) => { if (isRenderPlan(value)) setPlan(value); }}
      />
      <TextInput
        label="Render workspace ID"
        description="Leave empty to use the workspace returned by the API key. Set this only if the key sees more than one workspace."
        value={ownerId}
        onChange={setOwnerId}
        isOptional
        isDisabled={busy}
        status={ownerIdInvalid ? { type: "error", message: INVALID_ID_MESSAGE } : undefined}
      />
      <TextInput
        label="Render organization ID"
        description="Optional Scale or Enterprise organization ID for organization audit logs. Requires an organization audit key file on the server."
        value={orgId}
        onChange={setOrgId}
        isOptional
        isDisabled={busy}
        status={orgIdInvalid ? { type: "error", message: INVALID_ID_MESSAGE } : undefined}
      />
    </FormDrawer>
  );
}
