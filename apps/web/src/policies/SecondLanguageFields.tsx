import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { lazy, Suspense, useEffect, useRef } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/policiesRisksChecks";
import { LONG_CONTENT_MAX, TITLE_MAX } from "../shared/limits";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { InlineRow } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { Notice } from "../ui/states/Notice";
import { nativeLanguageName, POLICY_LANGUAGES, policyLanguageName, type SecondText } from "./secondText";
import { normalizePolicyDraft } from "./transport";

const PolicyEditor = lazy(() => import("../ui/forms/PolicyEditor"));

/** What is wrong with a typed second text, by field. */
export type SecondTextErrors = Partial<Record<keyof SecondText, string>>;

/** What still keeps a typed second text from being saved. A language not chosen yet is empty. */
export function secondTextErrors(text: SecondText): SecondTextErrors {
  const found: SecondTextErrors = {};
  if (!text.firstLanguage) found.firstLanguage = translate("policies.chooseLanguage");
  if (!text.language) found.language = translate("policies.chooseLanguage");
  else if (text.language === text.firstLanguage) found.language = translate("policies.chooseAnotherLanguage");
  if (!text.prevailingLanguage) found.prevailingLanguage = translate("policies.choosePrevailingText");
  if (!normalizePolicyDraft(text.title, "x")) {
    found.title = text.title.trim() ? translate("policies.titleLimit", { limit: formatInlineCount(TITLE_MAX) }) : translate("policies.enterAPolicyTitle");
  }
  if (!normalizePolicyDraft("x", text.content)) {
    found.content = text.content.trim() ? translate("policies.contentLimit", { limit: formatNumber(LONG_CONTENT_MAX) }) : translate("policies.enterPolicyText");
  }
  return found;
}

/** The policy's text in a second language on the draft form, or the button that adds one. */
export default function SecondLanguageFields({
  editorKey, access, value, onChange, errors, onUnsafe, outdatedLanguage, textsMatch, onTextsMatchChange, isDisabled, placeholders,
}: {
  /** A new key makes the editor read `value` again, for a text taken over from a newer save. */
  editorKey: number;
  access: WorkspaceAccess;
  value: SecondText | undefined;
  onChange: (value: SecondText | undefined, field?: keyof SecondText) => void;
  errors: SecondTextErrors;
  onUnsafe: (unsafe: boolean) => void;
  /** The language whose text this edit leaves behind. */
  outdatedLanguage: string | undefined;
  textsMatch: boolean;
  onTextsMatchChange: (match: boolean) => void;
  isDisabled: boolean;
  placeholders?: readonly string[];
}) {
  const { t } = useTranslation("policies-risks-checks");
  const heading = useRef<HTMLHeadingElement>(null);
  const addButton = useRef<HTMLButtonElement>(null);
  const isAdded = value !== undefined;
  const wasPressed = useRef(false);
  // The button that was pressed goes away, so focus moves to what took its place. A second text that comes or goes with
  // someone else's save leaves focus where it is.
  useEffect(() => {
    if (!wasPressed.current) return;
    wasPressed.current = false;
    (isAdded ? heading.current : addButton.current)?.focus();
  }, [isAdded]);

  const press = (next: SecondText | undefined) => {
    wasPressed.current = true;
    onChange(next);
  };

  if (!value) {
    return (
      <InlineRow>
        <Button ref={addButton} variant="secondary" label={t("policies.addSecondLanguage")} isDisabled={isDisabled}
          onClick={() => press({ firstLanguage: "", language: "", title: "", content: "", prevailingLanguage: "" })} />
      </InlineRow>
    );
  }
  const change = (field: keyof SecondText, next: string) => {
    const changed = { ...value, [field]: next };
    // The text that prevails keeps its place when its language is named anew.
    if ((field === "firstLanguage" || field === "language") && value[field] && value.prevailingLanguage === value[field]) {
      changed.prevailingLanguage = next;
    }
    onChange(changed, field);
  };
  const status = (field: keyof SecondText) => errors[field] ? { type: "error" as const, message: errors[field] } : undefined;
  const options = POLICY_LANGUAGES.map((code) => ({ value: code, label: nativeLanguageName(code) }));
  const named = value.language ? policyLanguageName(value.language) : undefined;
  return (
    <FormSection
      title={t("policies.secondLanguage")}
      headingRef={heading}
      actions={<Button variant="secondary" label={t("policies.removeSecondLanguage")} isDisabled={isDisabled} onClick={() => press(undefined)} />}
    >
      <FieldPair>
        <Selector label={t("policies.languageOfTextAbove")} options={options} value={value.firstLanguage || undefined}
          placeholder={t("policies.chooseLanguage")} isDisabled={isDisabled} status={status("firstLanguage")}
          onChange={(next) => change("firstLanguage", next)} />
        <Selector label={t("policies.languageOfSecondText")} options={options.filter(({ value: code }) => code !== value.firstLanguage)}
          value={value.language || undefined} placeholder={t("policies.chooseLanguage")} isDisabled={isDisabled} status={status("language")}
          onChange={(next) => change("language", next)} />
      </FieldPair>
      {value.firstLanguage && value.language && value.firstLanguage !== value.language && (
        <RadioList label={t("policies.prevailingChoice")} value={value.prevailingLanguage} isDisabled={isDisabled}
          status={status("prevailingLanguage")} onChange={(next) => change("prevailingLanguage", next)}>
          <RadioListItem value={value.firstLanguage} label={nativeLanguageName(value.firstLanguage)} align="first-line" />
          <RadioListItem value={value.language} label={nativeLanguageName(value.language)} align="first-line" />
        </RadioList>
      )}
      <TextInput label={named ? t("policies.titleInLanguageField", { language: named }) : t("policies.secondTitle")} value={value.title}
        isDisabled={isDisabled} status={status("title")} onChange={(next) => change("title", next)} />
      <Suspense fallback={<InlineTextSkeleton label={t("policies.loadingPolicyEditor")} />}>
        <PolicyEditor key={editorKey} access={access} label={named ? t("policies.textInLanguageField", { language: named }) : t("policies.secondText")}
          value={value.content} isDisabled={isDisabled} placeholders={placeholders} onUnsafe={onUnsafe}
          onChange={(next) => change("content", next)} status={status("content")} />
      </Suspense>
      {outdatedLanguage && (
        <>
          <Notice status="warning" title={t("policies.textMayBeOutdated", { language: policyLanguageName(outdatedLanguage) })} />
          <CheckboxInput label={t("policies.textsMatch")} value={textsMatch} onChange={onTextsMatchChange} isDisabled={isDisabled} />
        </>
      )}
    </FormSection>
  );
}
