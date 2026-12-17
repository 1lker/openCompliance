import { useTranslation } from "react-i18next";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";

export type Permission = "read" | "limited" | "records" | "extended";

export function grants(permission: Permission) {
  return { allowChanges: permission !== "read", allowRecordChanges: permission === "records" || permission === "extended", allowExtendedRecords: permission === "extended" };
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
        if (next === "read" || next === "limited" || next === "records" || next === "extended") onChange(next);
      }}
    >
      <RadioListItem align="first-line" value="read" label={t("assistants.permission.read")}
        description={t("assistants.permission.readHint")} />
      <RadioListItem align="first-line" value="limited" label={t("assistants.permission.limited")}
        description={t("assistants.permission.limitedHint")} />
      <RadioListItem align="first-line" value="records" label={t("assistants.permission.records")}
        description={t("assistants.permission.recordsHint")} />
      <RadioListItem align="first-line" value="extended" label={t("assistants.permission.extended")}
        description={t("assistants.permission.extendedHint")} />
    </RadioList>
  );
}
