import { ChevronUp, ListChecks } from "lucide-react";
import { RowActionButton } from "../ui/RowAction";
import { useTranslation } from "react-i18next";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopeEntryPicker } from "../program-scope/ScopeEntryPicker";
import { LINKED_ITEMS_MAX } from "../shared/limits";
import { ContentStack, RowWithAction } from "../ui/layout";
import { SelectionTray, type TrayItem } from "../ui/pickers/RecordPicker";
import type { RiskScopeSelection } from "./transport";

const MAX_SCOPE_ENTRIES = LINKED_ITEMS_MAX;

type PickerProps = {
  access: WorkspaceAccess;
  selected: RiskScopeSelection[];
  onChange: (selected: RiskScopeSelection[]) => void;
  onAccessError: (failure: unknown) => void;
  disabled: boolean;
};

/**
 * Scope entry selector inside RiskForm: delegates to the shared server-searched ScopeEntryPicker
 * (RecordPicker + SelectionTray) with names and types only (no raw IDs), loading only when opened.
 */
export default function RiskScopePicker({ access, selected, onChange, onAccessError, disabled }: PickerProps) {
  const { t } = useTranslation("policies-risks-checks");
  const [open, setOpen] = useState(false);
  const trayItems: TrayItem[] = selected.map((entry) => ({
    key: entry.id,
    label: entry.name,
    detail: <Text type="supporting" color="secondary">{t(`risks.scope.${entry.kind}`)}</Text>,
    onRemove: () => onChange(selected.filter(({ id }) => id !== entry.id)),
  }));
  const trigger = (
    <RowActionButton
      rowIcon={open ? ChevronUp : ListChecks}
      label={open ? t("risks.hideScope") : t("risks.chooseScope")}
      variant="secondary"
      aria-expanded={open}
      aria-controls={open ? "risk-scope-choices" : undefined}
      isDisabled={disabled}
      onClick={() => setOpen((current) => !current)}
    />
  );

  return (
    <ContentStack as="section" aria-labelledby="risk-scope-heading">
      <RowWithAction
        summary={<Heading id="risk-scope-heading" level={3} accessibilityLevel={2}>{t("risks.scopeEntries")}</Heading>}
        action={trigger}
      />
      {!open && selected.length > 0 && (
        <SelectionTray items={trayItems} count={selected.length} limit={MAX_SCOPE_ENTRIES} isDisabled={disabled} />
      )}
      {open && (
        <ContentStack id="risk-scope-choices">
          <ScopeEntryPicker
            access={access}
            mode="register"
            selected={selected}
            onChange={onChange}
            limit={MAX_SCOPE_ENTRIES}
            trayPlacement="drawer-footer"
            disabled={disabled}
            onAccessError={onAccessError}
          />
        </ContentStack>
      )}
    </ContentStack>
  );
}
