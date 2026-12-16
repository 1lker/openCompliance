import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { MachineText } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { isDigitaloceanPlan, PLAN_OPTIONS } from "./catalog";
import type { DigitaloceanPlan } from "./transport";

export type ConnectDialogMode = "connect" | "reconnect" | "plan";

const TITLES: Record<ConnectDialogMode, string> = {
  get connect() { return connectorText("providers.digitalocean.connectDigitalOcean"); },
  get reconnect() { return connectorText("providers.digitalocean.reconnectDigitalOcean"); },
  get plan() { return connectorText("providers.digitalocean.changeDigitalOceanPlan"); },
};

const SUBMIT_LABELS: Record<ConnectDialogMode, string> = {
  get connect() { return connectorText("providers.digitalocean.connectDigitalOcean"); },
  get reconnect() { return connectorText("providers.digitalocean.reconnectDigitalOcean"); },
  get plan() { return connectorText("providers.digitalocean.savePlan"); },
};

/**
 * Connects or updates DigitalOcean using the server-managed read-only PAT file.
 * Raw tokens are never entered in the browser or sent in HTTP bodies.
 */
export default function ConnectDialog({
  mode,
  initialPlan,
  secretReference,
  busy,
  error,
  onSave,
  onClose,
}: {
  mode: ConnectDialogMode;
  initialPlan: DigitaloceanPlan;
  secretReference: string | null;
  busy: boolean;
  error: string;
  onSave: (plan: DigitaloceanPlan) => void;
  onClose: () => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const [plan, setPlan] = useState<DigitaloceanPlan>(initialPlan);

  return (
    <FormDialog
      title={TITLES[mode]}
      subtitle={tProvider("providers.digitalocean.openComplianceReadsTheCustomScopedReadOnly")}
      submitLabel={SUBMIT_LABELS[mode]}
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={() => { if (!busy) onSave(plan); }}
    >
      <Selector
        label={tProvider("providers.digitalocean.plan")}
        description={tProvider("providers.digitalocean.selectCSPMBasicIfThisTeamSubscribesTo")}
        value={plan}
        options={[...PLAN_OPTIONS]}
        isDisabled={busy}
        onChange={(value) => { if (isDigitaloceanPlan(value)) setPlan(value); }}
      />
      {secretReference && (
        <Text color="secondary">
          {tProvider("providers.digitalocean.tokenFileOnServer")} <MachineText as="span">{secretReference}</MachineText>
        </Text>
      )}
    </FormDialog>
  );
}
