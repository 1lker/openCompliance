import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useTranslation } from "react-i18next";
import { isTrimmedText, trimProgramText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { ContentStack, InlineRow, RecordText, RecordTexts, TightStack } from "../ui/layout";
import { MAX_SCENARIOS, type Scenario } from "./transport";

const fields = ["threat", "vulnerability", "asset"] as const;

export function Scenarios({ scenarios }: { scenarios: Scenario[] }) {
  const { t } = useTranslation();
  return (
    <ContentStack>
      {scenarios.map((scenario, index) => {
        const name = t("riskHistory.scenario", { number: formatInlineCount(index + 1) });
        return (
          <TightStack key={index}>
            <Text weight="semibold">{name}</Text>
            <RecordTexts aria-label={name}>
              {fields.map((field) => (
                <RecordText key={field} label={t(`riskHistory.${field}`)}>
                  <Text>{scenario[field]}</Text>
                </RecordText>
              ))}
            </RecordTexts>
          </TightStack>
        );
      })}
    </ContentStack>
  );
}

export function ScenarioEditor({ scenarios, locked, error, onChange }: {
  scenarios: Scenario[];
  locked: boolean;
  error?: string;
  onChange: (next: Scenario[]) => void;
}) {
  const { t } = useTranslation();
  return (
    <ContentStack>
      {scenarios.map((scenario, index) => (
        <ContentStack key={index}>
          <InlineRow justify="between">
            <Text weight="semibold">{t("riskHistory.scenario", { number: formatInlineCount(index + 1) })}</Text>
            <Button type="button" variant="ghost" icon={<Icon icon="close" />}
              label={t("riskHistory.remove", { number: formatInlineCount(index + 1) })} isDisabled={locked}
              onClick={() => onChange(scenarios.filter((_, position) => position !== index))} />
          </InlineRow>
          {fields.map((field) => (
            <TextInput key={field} label={t(`riskHistory.${field}`)} value={scenario[field]}
              isDisabled={locked}
              status={error && !isTrimmedText(trimProgramText(scenario[field]), TITLE_MAX)
                ? { type: "error", message: error } : undefined}
              onChange={(value) => onChange(scenarios.map((item, position) =>
                position === index ? { ...item, [field]: value } : item))} />
          ))}
        </ContentStack>
      ))}
      {scenarios.length < MAX_SCENARIOS ? (
        <InlineRow>
          <Button type="button" variant="secondary" label={t("riskHistory.add")} icon={<Icon icon="oc:add" />}
            isDisabled={locked} onClick={() => onChange([...scenarios, { threat: "", vulnerability: "", asset: "" }])} />
        </InlineRow>
      ) : <Text color="secondary">{t("riskHistory.limit")}</Text>}
    </ContentStack>
  );
}
