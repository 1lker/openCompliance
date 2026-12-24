import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { InlineRow } from "../ui/layout";
import { Notice } from "../ui/states/Notice";
import { languagesOf, nativeLanguageName, policyLanguageName, readingLanguage, type SecondText } from "./secondText";
import type { PolicyRevision } from "./transport";

/** The languages a text is shown in, the one shown and how to change it; nothing for a policy in one language. */
export function usePolicyTextLanguage(second: SecondText | null | undefined, preferred?: string | null) {
  const { i18n } = useTranslation("policies-risks-checks");
  const [chosen, setChosen] = useState<string>();
  if (!second) return { language: undefined, setLanguage: setChosen };
  const languages = languagesOf(second);
  const language = [chosen, preferred].find((code) => code && (code === languages.first || code === languages.second))
    ?? readingLanguage(languages, i18n.language);
  return { language, setLanguage: setChosen };
}

/** Changes which of a policy's two texts is shown, and says which one prevails. */
export function PolicyLanguageSwitch({ second, value, onChange, isDisabled }: {
  second: SecondText;
  value: string | undefined;
  onChange: (language: string) => void;
  isDisabled?: boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <InlineRow>
      <SegmentedControl label={t("policies.textLanguage")} value={value ?? second.prevailingLanguage} onChange={onChange} isDisabled={isDisabled}>
        <SegmentedControlItem value={second.firstLanguage} label={nativeLanguageName(second.firstLanguage)} />
        <SegmentedControlItem value={second.language} label={nativeLanguageName(second.language)} />
      </SegmentedControl>
      <Text type="supporting" color="secondary">
        {t("policies.prevailingText", { language: policyLanguageName(second.prevailingLanguage) })}
      </Text>
    </InlineRow>
  );
}

/** Says that one of a revision's two texts was left behind when the other changed; nothing when both match. */
export function OutdatedTextNotice({ revision }: { revision: PolicyRevision }) {
  const { t } = useTranslation("policies-risks-checks");
  const { outdatedLanguage } = revision;
  if (!outdatedLanguage) return null;
  const undecided = revision.state === "draft" || revision.state === "in_review" || revision.state === "changes_requested";
  return (
    <Notice
      status="warning"
      title={t("policies.textMayBeOutdated", { language: policyLanguageName(outdatedLanguage) })}
      description={undecided ? t("policies.compareTextsBeforeApproving") : undefined}
    />
  );
}
