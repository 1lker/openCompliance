import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { MachineText } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { isDigitaloceanPlan, PLAN_OPTIONS } from "./catalog";
import type { DigitaloceanPlan } from "./transport";

export type ConnectDialogMode = "connect" | "reconnect" | "plan";

const TITLES: Record<ConnectDialogMode, string> = {
  connect: "Connect DigitalOcean",
  reconnect: "Reconnect DigitalOcean",
  plan: "Change DigitalOcean plan",
};

const SUBMIT_LABELS: Record<ConnectDialogMode, string> = {
  connect: "Connect DigitalOcean",
  reconnect: "Reconnect DigitalOcean",
  plan: "Save plan",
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
  const [plan, setPlan] = useState<DigitaloceanPlan>(initialPlan);

  return (
    <FormDialog
      title={TITLES[mode]}
      subtitle="Open Compliance reads the custom-scoped read-only Personal Access Token from the server token file and verifies your team identity."
      submitLabel={SUBMIT_LABELS[mode]}
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={() => { if (!busy) onSave(plan); }}
    >
      <Selector
        label="Plan"
        description="Select CSPM Basic if this team subscribes to DigitalOcean CSPM Basic workload coverage; paid add-ons not enabled read as insufficient evidence."
        value={plan}
        options={[...PLAN_OPTIONS]}
        isDisabled={busy}
        onChange={(value) => { if (isDigitaloceanPlan(value)) setPlan(value); }}
      />
      {secretReference && (
        <Text color="secondary">
          Token file on server: <MachineText as="span">{secretReference}</MachineText>
        </Text>
      )}
    </FormDialog>
  );
}
