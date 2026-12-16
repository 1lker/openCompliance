import { useTranslation } from "react-i18next";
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
  const { t } = useTranslation("workspace-admin");
  return (
    <RadioList
      label={t("assistants.permission.access")}
      value={value}
      isDisabled={disabled}
      onChange={(next) => {
        if (next === "read" || next === "limited" || next === "records") onChange(next);
      }}
    >
      <RadioListItem align="first-line" value="read" label={t("assistants.permission.read")}
        description={t("assistants.permission.readHint")} />
      <RadioListItem align="first-line" value="limited" label={t("assistants.permission.limited")}
        description={t("assistants.permission.limitedHint")} />
      <RadioListItem align="first-line" value="records" label={t("assistants.permission.records")}
        description={t("assistants.permission.recordsHint")} />
    </RadioList>
  );
}
