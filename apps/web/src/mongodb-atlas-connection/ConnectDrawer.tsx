import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { isValidAtlasId, isValidClientId } from "./catalog";

export type ConnectDrawerMode = "connect" | "reconnect" | "update";

const TITLES: Record<ConnectDrawerMode, string> = {
  get connect() { return connectorText("providers.mongodbAtlas.connectMongoDBAtlas"); },
  get reconnect() { return connectorText("providers.mongodbAtlas.reconnectMongoDBAtlas"); },
  get update() { return connectorText("providers.mongodbAtlas.editMongoDBAtlasConnection"); },
};

const SUBMIT_LABELS: Record<ConnectDrawerMode, string> = {
  get connect() { return connectorText("providers.mongodbAtlas.connectMongoDBAtlas"); },
  get reconnect() { return connectorText("providers.mongodbAtlas.reconnectMongoDBAtlas"); },
  get update() { return connectorText("providers.common.saveConnection"); },
};

export function ConnectDrawer({
  isOpen,
  mode,
  defaultOrgId,
  currentOrgId,
  currentClientId,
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
  busy: boolean;
  error: string;
  onSave: (input: { orgId: string; clientId: string }) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const initialOrgId = currentOrgId ?? defaultOrgId ?? "";
  const initialClientId = currentClientId ?? "";
  const [orgId, setOrgId] = useState(initialOrgId);
  const [clientId, setClientId] = useState(initialClientId);
  const [touchedOrg, setTouchedOrg] = useState(false);
  const [touchedClient, setTouchedClient] = useState(false);
  const [submitted, setSubmitted] = useState(false);

  const trimmedOrg = orgId.trim();
  const trimmedClient = clientId.trim();

  const orgMissing = trimmedOrg === "" && !defaultOrgId;
  const orgInvalid = trimmedOrg !== "" && !isValidAtlasId(trimmedOrg);
  const clientInvalid = trimmedClient !== "" && !isValidClientId(trimmedClient);

  const orgError = orgMissing
    ? t("providers.mongodbAtlas.enterTheMongoDBAtlasOrganizationID")
    : orgInvalid
      ? t("providers.mongodbAtlas.use1To64LettersNumbersHyphensOr")
      : undefined;

  const clientError = clientInvalid
    ? t("providers.mongodbAtlas.clientIDCannotContainSpacesOrColons")
    : undefined;

  const hasValidationError = Boolean(orgError || clientError);
  const isDirty = trimmedOrg !== initialOrgId || trimmedClient !== initialClientId;

  return (
    <FormDrawer
      isOpen={isOpen}
      title={TITLES[mode]}
      submitLabel={SUBMIT_LABELS[mode]}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      onSubmit={() => {
        setSubmitted(true);
        if (!hasValidationError && !busy) {
          onSave({ orgId: trimmedOrg, clientId: trimmedClient });
        }
      }}
      onClose={onClose}
    >
      <FormSection title={t("providers.common.connection")} description={t("providers.mongodbAtlas.verifiesYourServerCredentialAndConnectsThisMongoDB")}>
      <TextInput
        label={t("providers.common.organizationID")}
        labelTooltip={defaultOrgId
          ? t("providers.mongodbAtlas.foundUnderOrganizationSettingsInAtlasLeaveEmpty", { v0: defaultOrgId })
          : t("providers.mongodbAtlas.the24CharacterOrganizationIDUnderOrganizationSettings")}
        value={orgId}
        onChange={setOrgId}
        onBlur={() => setTouchedOrg(true)}
        isOptional={Boolean(defaultOrgId)}
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={(submitted || touchedOrg) && orgError ? { type: "error", message: orgError } : undefined}
      />
      <TextInput
        label={t("providers.mongodbAtlas.serviceAccountClientID")}
        labelTooltip={t("providers.mongodbAtlas.theOAuth20ServiceAccountClientID")}
        value={clientId}
        onChange={setClientId}
        onBlur={() => setTouchedClient(true)}
        isOptional
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={(submitted || touchedClient) && clientError ? { type: "error", message: clientError } : undefined}
      />
      </FormSection>
    </FormDrawer>
  );
}
