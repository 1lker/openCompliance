import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { readRegister, type Kind, type Revision } from "../governance/api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { ContentStack, TightStack } from "../ui/layout";
import { FieldPair } from "../ui/forms/FormSection";
import { SearchPicker } from "../ui/pickers/SearchPicker";
import { inlineCount } from "../i18n/auditEngagements";

export type ChosenRevision = Pick<Revision, "id" | "revision" | "title" | "kind">;

export function GovernancePicker({ access, disabled, selected, held, onSelect, onAuthFailure }: {
  access: WorkspaceAccess; disabled: boolean; selected: ChosenRevision[]; held?: readonly string[];
  onSelect: (record: ChosenRevision) => void; onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("audit-engagements");
  const { t: g } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  function picker(kind: Kind) {
    const chosen = selected.filter(record => record.kind === kind);
    return <SearchPicker<Revision> access={access} isOptional isDisabled={disabled}
      label={t(kind === "process" ? "pinProcess" : kind === "ai_system" ? "pinSystem" : "pinObligation")}
      value={null}
      words={{ placeholder: g("pick"), emptyList: g("pickEmpty"), noMatch: g("pickNone"),
        moreMatch: g("pickMore"), loadFailed: g("pickFailure") }}
      search={(scope, q, signal) => readRegister(scope, kind, new URLSearchParams(q.trim() ? { kind, q } : { kind }), signal)}
      toItem={record => ({ id: record.id, label: t("pinnedRevision", { title: record.title, number: inlineCount(record.revision) }) })}
      unavailableReason={id => held?.includes(id) || chosen.some(row => row.id === id) ? t("alreadyInThisEngagement") : undefined}
      onAccessError={error => onAuthFailure(isAuthError(error) ? error : undefined)}
      onChange={record => { if (record) onSelect(record); }} />;
  }
  return <ContentStack as="section" aria-labelledby="engagement-governance-picker-heading">
    <TightStack>
      <Heading level={3} accessibilityLevel={2} id="engagement-governance-picker-heading">{t("pinTitle")}</Heading>
      <Text color="secondary">{t("pinHelp")}</Text>
    </TightStack>
    <FieldPair>{picker("obligation")}{picker("ai_system")}</FieldPair>
    {picker("process")}
  </ContentStack>;
}
