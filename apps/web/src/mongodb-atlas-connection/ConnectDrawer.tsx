import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { MachineText } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { isValidAtlasId, isValidClientId } from "./catalog";

export type ConnectDrawerMode = "connect" | "reconnect" | "update";

const TITLES: Record<ConnectDrawerMode, string> = {
  connect: "Connect MongoDB Atlas",
  reconnect: "Reconnect MongoDB Atlas",
  update: "Update MongoDB Atlas connection",
};

const SUBMIT_LABELS: Record<ConnectDrawerMode, string> = {
  connect: "Connect MongoDB Atlas",
  reconnect: "Reconnect MongoDB Atlas",
  update: "Save connection",
};

export function ConnectDrawer({
  isOpen,
  mode,
  defaultOrgId,
  currentOrgId,
  currentClientId,
  secretReference,
  busy,
  error,
  onSave,
  onClose,
}: {
  isOpen: boolean;
  mode: ConnectDrawerMode;
  defaultOrgId: string | null;
  currentOrgId: string | null;
  currentClientId: string | null;
  secretReference: string;
  busy: boolean;
  error: string;
  onSave: (input: { orgId: string; clientId: string }) => void;
  onClose: () => void;
}) {
  const initialOrgId = currentOrgId ?? defaultOrgId ?? "";
  const initialClientId = currentClientId ?? "";
  const [orgId, setOrgId] = useState(initialOrgId);
  const [clientId, setClientId] = useState(initialClientId);
  const [touchedOrg, setTouchedOrg] = useState(false);
  const [touchedClient, setTouchedClient] = useState(false);

  const trimmedOrg = orgId.trim();
  const trimmedClient = clientId.trim();

  const orgMissing = trimmedOrg === "" && !defaultOrgId;
  const orgInvalid = trimmedOrg !== "" && !isValidAtlasId(trimmedOrg);
  const clientInvalid = trimmedClient !== "" && !isValidClientId(trimmedClient);

  const orgStatus = orgInvalid
    ? { type: "error" as const, message: "Use 1 to 64 letters, numbers, hyphens, or underscores." }
    : touchedOrg && orgMissing
      ? { type: "error" as const, message: "Enter the MongoDB Atlas organization ID." }
      : undefined;

  const clientStatus = clientInvalid
    ? { type: "error" as const, message: "Client ID cannot contain spaces or colons (:)." }
    : undefined;

  const disabledReason = orgMissing
    ? "Enter the MongoDB Atlas organization ID."
    : orgInvalid
      ? "Enter a valid MongoDB Atlas organization ID."
      : clientInvalid
        ? "Enter a valid Service Account client ID without spaces or colons."
        : undefined;

  const isDirty = trimmedOrg !== initialOrgId || trimmedClient !== initialClientId;

  return (
    <FormDrawer
      isOpen={isOpen}
      title={TITLES[mode]}
      subtitle="Open Compliance verifies the Service Account using the client secret file on the server and stores no secret in the browser."
      submitLabel={SUBMIT_LABELS[mode]}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      disabledReason={disabledReason}
      onSubmit={() => {
        setTouchedOrg(true);
        setTouchedClient(true);
        if (!disabledReason && !busy) {
          onSave({ orgId: trimmedOrg, clientId: trimmedClient });
        }
      }}
      onClose={onClose}
    >
      <TextInput
        label="Organization ID"
        description={defaultOrgId
          ? `Found under Organization Settings in Atlas. Leave empty to use the server default (${defaultOrgId}).`
          : "The 24-character organization ID under Organization Settings in MongoDB Atlas."}
        value={orgId}
        onChange={setOrgId}
        onBlur={() => setTouchedOrg(true)}
        isOptional={Boolean(defaultOrgId)}
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={orgStatus}
      />
      <TextInput
        label="Service Account Client ID"
        description="The OAuth 2.0 Service Account Client ID. Leave empty to use the server default if configured."
        value={clientId}
        onChange={setClientId}
        onBlur={() => setTouchedClient(true)}
        isOptional
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={touchedClient || clientInvalid ? clientStatus : undefined}
      />
      {secretReference && (
        <Text color="secondary">
          Client secret file on server: <MachineText as="span">{secretReference}</MachineText>
        </Text>
      )}
    </FormDrawer>
  );
}
