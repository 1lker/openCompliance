import { Icon } from "@astryxdesign/core/Icon";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { GroupBand } from "./layout/Rows";
import { SetupStepMark, type SetupStageState } from "./status/SetupStageText";
import { formatCount } from "./format";
import "./ui.css";

/** Keep each destination reachable on phones. The labels wrap below the indicators. */
export function SetupSteps({ label, steps, active, reached, onSelect }: {
  label: string;
  steps: string[];
  active: number;
  reached: number;
  onSelect: (index: number) => void;
}) {
  return (
    <Stepper className="oc-setup-steps" activeStep={active} label={label} orientation="horizontal"
      horizontalOptions={{ minimumStepWidth: 0, collapsedVariant: "withLabelAndControls" }} onStepClick={onSelect}>
      {steps.map((name, index) => (
        <Step key={index} step={index} label={name} isDisabled={index > reached} />
      ))}
    </Stepper>
  );
}

/** The shared muted group band with no disclosure. All setup choices stay in view. */
export function SetupGroupHeading({ label, count, state }: {
  label: string;
} & ({ count: number; state?: never } | { count: string; state: SetupStageState })) {
  if (state) {
    const current = state === "in_progress";
    return (
      <h3 className="oc-setup-phase-heading" aria-current={current ? "step" : undefined}>
        <GroupBand
          leading={<Icon icon="chevronDown" size="sm" color="secondary" />}
          label={label}
          count={count}
          current={current}
          end={state !== "not_started" && <SetupStepMark state={state} />}
        />
      </h3>
    );
  }
  return (
    <div className="oc-setup-group-heading">
      <Text as="h3" color="secondary" weight="medium">{label}</Text>
      <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(count)}</Text>
    </div>
  );
}

export function SelectionFooter({ label, names, actions }: { label: string; names: string; actions: ReactNode }) {
  return (
    <div className="oc-selection-footer">
      <div aria-live="polite">
        <Text type="label">{label}</Text>
        {names && <Text type="supporting" color="secondary">{names}</Text>}
      </div>
      {actions}
    </div>
  );
}

/** An ordered setup step keeps its name, status and action visible even while the status loads. */
export function SetupActionRow({ title, status, description, action }: {
  title: ReactNode;
  status?: ReactNode;
  description?: ReactNode;
  action: ReactNode;
}) {
  return (
    <div className="oc-setup-action-row">
      <div className="oc-setup-action-title">{title}</div>
      {status && <div className="oc-setup-action-status">{status}</div>}
      {description && <div className="oc-setup-action-description">{description}</div>}
      <div className="oc-setup-action-end">{action}</div>
    </div>
  );
}
