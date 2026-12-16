import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";

export type Permission = "read" | "limited" | "records";

export function grants(permission: Permission) {
  return { allowChanges: permission !== "read", allowRecordChanges: permission === "records" };
}

export function AssistantPermissions({ value, onChange, disabled }: {
  value: Permission;
  onChange: (permission: Permission) => void;
  disabled: boolean;
}) {
  return (
    <RadioList
      label="Assistant access"
      value={value}
      isDisabled={disabled}
      onChange={(next) => {
        if (next === "read" || next === "limited" || next === "records") onChange(next);
      }}
    >
      <RadioListItem align="first-line" value="read" label="Read only"
        description="View records you can access." />
      <RadioListItem align="first-line" value="limited" label="Read, comment and create tasks"
        description="Discuss records and assign new tasks." />
      <RadioListItem align="first-line" value="records" label="Read and manage records"
        description="Also manage controls, policies, risks, vendors, tasks, corrective actions, incidents, evidence requests, audits and access reviews. Approvals and sign-offs stay in the app." />
    </RadioList>
  );
}
