import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { lazy, Suspense, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useNewerRecord } from "../ui/forms/useNewerRecord";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { SavedTextChanges } from "./SavedTextChanges";
import SecondLanguageFields, { secondTextErrors, type SecondTextErrors } from "./SecondLanguageFields";
import { nativeLanguageName, outdatedAfterEdit, policyLanguageName, sameSecondText, type SecondText } from "./secondText";
import { normalizePolicyDraft, normalizePolicyReason, normalizeSecondText, type PolicyChange, type PolicyDraft, type PolicyRevision } from "./transport";
import { LONG_CONTENT_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";

const PolicyEditor = lazy(() => import("../ui/forms/PolicyEditor"));

type Fields = {
  title: string;
  content: string;
  changeClass: PolicyChange["changeClass"] | undefined;
  reason: string;
  /** The three parts of the second text are absent together, for a policy in one language. */
  languages: Pick<SecondText, "firstLanguage" | "language" | "prevailingLanguage"> | undefined;
  secondTitle: string | undefined;
  secondContent: string | undefined;
};

function secondFields(second: SecondText | undefined): Pick<Fields, "languages" | "secondTitle" | "secondContent"> {
  if (!second) return { languages: undefined, secondTitle: undefined, secondContent: undefined };
  const { firstLanguage, language, prevailingLanguage, title, content } = second;
  return { languages: { firstLanguage, language, prevailingLanguage }, secondTitle: title, secondContent: content };
}

/** The second text of the form's values; nothing unless all its parts are there. */
function secondOf({ languages, secondTitle, secondContent }: Fields): SecondText | undefined {
  if (!languages || secondTitle === undefined || secondContent === undefined) return undefined;
  return { ...languages, title: secondTitle, content: secondContent };
}

/**
 * Someone else removed the second text, or put one in another language in its place, while this person changed a part
 * of it: what they have in the form is kept whole, so that nothing typed disappears or stands under the wrong language.
 * When only this person named the language anew, the saved text is still the same one, and an edit to it is taken over.
 */
function keepSecondWhole(merged: Fields, saved: Fields, draft: Fields, opened: Fields): Fields {
  const hasOwnPart = merged.languages !== saved.languages || merged.secondTitle !== saved.secondTitle
    || merged.secondContent !== saved.secondContent;
  const savedLanguage = saved.languages?.language;
  const isSameText = savedLanguage !== undefined
    && (savedLanguage === draft.languages?.language || savedLanguage === opened.languages?.language);
  if (!hasOwnPart || isSameText) return merged;
  return { ...merged, languages: draft.languages, secondTitle: draft.secondTitle, secondContent: draft.secondContent };
}

function languagesLabel(languages: Fields["languages"]): string | undefined {
  return languages && [languages.firstLanguage, languages.language].map((code) => code ? nativeLanguageName(code) : "—").join(" · ");
}

type Errors = { title?: string; content?: string; changeClass?: string; reason?: string };

export default function PolicyDraftForm({
  access,
  initial,
  mode = initial ? "revise" : "create",
  requiresChangeClass = Boolean(initial) && mode === "revise",
  busy,
  error,
  onSave,
  onCancel,
  returnFocusFallbackRef,
  placeholders,
}: {
  access: WorkspaceAccess;
  initial?: PolicyRevision;
  mode?: "create" | "edit" | "revise";
  /** True once a revision of this policy has been published, so Material vs. Minor applies. */
  requiresChangeClass?: boolean;
  busy: boolean;
  error: string;
  onSave: (draft: PolicyDraft, change?: PolicyChange) => void;
  onCancel: () => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  /** Every placeholder the shipped templates declare; the ones still in the text are marked and counted. */
  placeholders?: readonly string[];
}) {
  const { t } = useTranslation("policies-risks-checks");
  const initialChangeClass = mode === "edit" ? initial?.change?.class : undefined;
  const initialChangeReason = mode === "edit" ? (initial?.change?.reason ?? "") : "";
  const [title, setTitle] = useState(initial?.title ?? "");
  const [unsafe, setUnsafe] = useState(false);
  const [content, setContent] = useState(initial?.content ?? "");
  const [changeClass, setChangeClass] = useState<PolicyChange["changeClass"] | undefined>(initialChangeClass);
  const [reason, setReason] = useState(initialChangeReason);
  const [errors, setErrors] = useState<Errors>({});
  /** The policy as the form was opened on it, to tell what someone else changed. */
  const opened = useRef(initial);
  /** The editor reads its text once, so a text taken over from a newer save needs a new editor. */
  const [editorKey, setEditorKey] = useState(0);
  const [secondEditorKey, setSecondEditorKey] = useState(0);
  const initialSecond = initial?.secondText ?? undefined;
  const [second, setSecond] = useState<SecondText | undefined>(initialSecond);
  const [secondUnsafe, setSecondUnsafe] = useState(false);
  const [secondErrors, setSecondErrors] = useState<SecondTextErrors>({});
  const [textsMatch, setTextsMatch] = useState(false);
  /** Someone else saved a text while this form was open, so nobody has read the pair it holds now. */
  const [notCompared, setNotCompared] = useState(false);
  const outdatedLanguage = initial && outdatedAfterEdit(initial, { title, content, secondText: second }, notCompared);
  const isUnsafe = unsafe || (second !== undefined && secondUnsafe);

  const titleValid = Boolean(normalizePolicyDraft(title, "x"));
  const contentValid = Boolean(normalizePolicyDraft("x", content));
  const changeReason = normalizePolicyReason(reason);
  const needsChangeClass = Boolean(initial) && requiresChangeClass;

  const savedContent = initial?.content ?? "";
  const savedSecondContent = initialSecond?.content;
  const secondLanguage = initialSecond?.language || second?.language;
  const secondTextLabel = secondLanguage ? t("policies.textInLanguageField", { language: policyLanguageName(secondLanguage) }) : t("policies.secondText");
  const newer = useNewerRecord<Fields>({
    // A draft is also saved in place and sent on under the same revision number.
    record: initial && { revision: `${initial.revision}.${initial.draftEdits}.${initial.state}` },
    valuesOf: () => ({ title: initial?.title ?? "", content: savedContent, changeClass: initialChangeClass, reason: initialChangeReason, ...secondFields(initialSecond) }),
    draft: { title, content, changeClass, reason, ...secondFields(second) },
    settle: keepSecondWhole,
    fields: [
      { key: "title", label: t("policies.policyTitle"), show: (values) => values.title },
      {
        key: "content",
        label: t("policies.policyText"),
        isWhole: true,
        // The person's own text is in the editor below; only what someone else wrote is shown here.
        show: (values) => values.content === savedContent
          ? <SavedTextChanges label={t("policies.policyText")} opened={opened.current?.content ?? ""} saved={savedContent} />
          : null,
      },
      {
        key: "languages",
        label: t("policies.secondLanguage"),
        show: ({ languages }) => languages
          ? `${languagesLabel(languages)}${languages.prevailingLanguage ? `. ${t("policies.prevailingText", { language: policyLanguageName(languages.prevailingLanguage) })}` : ""}`
          : "—",
      },
      {
        key: "secondTitle",
        label: secondLanguage ? t("policies.titleInLanguageField", { language: policyLanguageName(secondLanguage) }) : t("policies.secondTitle"),
        show: (values) => values.secondTitle || "—",
      },
      {
        key: "secondContent",
        label: secondTextLabel,
        isWhole: true,
        show: (values) => {
          if (values.secondContent === savedSecondContent) {
            return <SavedTextChanges label={secondTextLabel} opened={opened.current?.secondText?.content ?? ""} saved={savedSecondContent ?? ""} />;
          }
          return values.secondContent === undefined ? "—" : null;
        },
      },
      // A new revision states its own change, so only a draft edited in place has one to compare.
      ...(mode === "edit" && needsChangeClass ? [
        {
          key: "changeClass" as const,
          label: t("policies.changeClass"),
          show: (values: Fields) => values.changeClass ? t(`policies.${values.changeClass}`) : "—",
        },
        // Only a minor change states a reason, as in the form below.
        ...(initialChangeClass === "minor"
          ? [{ key: "reason" as const, label: t("policies.reasonForAMinorChange"), show: (values: Fields) => values.reason || "—" }]
          : []),
      ] : []),
    ],
    apply: (merged) => {
      const before = opened.current;
      if (before && initial && (before.title !== initial.title || before.content !== savedContent
        || !sameSecondText(before.secondText, initialSecond))) {
        setNotCompared(true);
        // It was said of the texts as they were before.
        setTextsMatch(false);
      }
      opened.current = initial;
      setTitle(merged.title);
      setChangeClass(merged.changeClass);
      setReason(merged.reason);
      if (merged.content !== content) {
        setContent(merged.content);
        setEditorKey((key) => key + 1);
      }
      const mergedSecond = secondOf(merged);
      setSecond(mergedSecond);
      if (mergedSecond?.content !== second?.content) {
        setSecondEditorKey((key) => key + 1);
        setSecondUnsafe(false);
      }
      setSecondErrors({});
      setErrors({});
    },
    isBusy: busy,
    hasError: error !== "",
    resend: submit,
  });

  function submit() {
    if (isUnsafe) return;
    const found: Errors = {};
    if (!titleValid) found.title = title.trim() ? t("policies.titleLimit", { limit: formatInlineCount(TITLE_MAX) }) : t("policies.enterAPolicyTitle");
    if (!contentValid) found.content = content.trim() ? t("policies.contentLimit", { limit: formatNumber(LONG_CONTENT_MAX) }) : t("policies.enterPolicyText");
    if (needsChangeClass && !changeClass) found.changeClass = t("policies.chooseChangeClass");
    else if (needsChangeClass && changeClass === "minor" && !changeReason) {
      found.reason = reason.trim() ? t("policies.reasonLimit", { limit: formatNumber(TEXT_MAX) }) : t("policies.minorChangeRequired");
    }
    setErrors(found);
    const secondFound = second ? secondTextErrors(second) : {};
    setSecondErrors(secondFound);
    const draft = normalizePolicyDraft(title, content);
    const secondText = second && normalizeSecondText(second);
    if (draft && Object.keys(found).length === 0 && Object.keys(secondFound).length === 0) {
      newer.onSave();
      onSave(
        secondText ? { ...draft, secondText, ...(outdatedLanguage && (textsMatch || notCompared) ? { textsMatch } : {}) } : draft,
        needsChangeClass && changeClass
          ? { changeClass, changeReason: changeClass === "minor" ? (changeReason ?? null) : null }
          : undefined,
      );
    }
  }

  const drawerTitle = mode === "edit"
    ? t("policies.editDraft")
    : mode === "revise"
      ? t("policies.newDraftRevision")
      : t("policies.newPolicy");

  return (
    <FormDrawer title={drawerTitle} size="page"
      submitLabel={t("policies.saveDraft")} isSubmitting={busy} error={error} disabledReason={isUnsafe ? t("policies.resolveFormatting") : undefined} onSubmit={submit} onClose={onCancel}
      returnFocusFallbackRef={returnFocusFallbackRef}
      isDirty={
        isUnsafe || !sameSecondText(second, initialSecond) || textsMatch || title !== (initial?.title ?? "")
        || content !== (initial?.content ?? "")
        || changeClass !== initialChangeClass
        || reason !== initialChangeReason
      }>
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <TextInput label={t("policies.policyTitle")} value={title} isDisabled={busy}
        onChange={(value) => { setTitle(value); setErrors((current) => ({ ...current, title: undefined })); }}
        onBlur={() => { if (!titleValid) setErrors((current) => ({ ...current, title: t("policies.titleLimit", { limit: formatInlineCount(TITLE_MAX) }) })); }}
        status={errors.title ? { type: "error", message: errors.title } : undefined} />
      <Suspense fallback={<InlineTextSkeleton label={t("policies.loadingPolicyEditor")} />}>
        <PolicyEditor key={editorKey} access={access} onUnsafe={setUnsafe} value={content} isDisabled={busy} placeholders={placeholders}
          onChange={(value) => { setContent(value); setErrors((current) => ({ ...current, content: undefined })); }}
          onBlur={() => { if (!contentValid) setErrors((current) => ({ ...current, content: t("policies.contentLimit", { limit: formatNumber(LONG_CONTENT_MAX) }) })); }}
          status={errors.content ? { type: "error", message: errors.content } : undefined} />
      </Suspense>
      <SecondLanguageFields editorKey={secondEditorKey} access={access} value={second} errors={secondErrors} onUnsafe={setSecondUnsafe}
        outdatedLanguage={outdatedLanguage} textsMatch={textsMatch} onTextsMatchChange={setTextsMatch} isDisabled={busy} placeholders={placeholders}
        onChange={(value, field) => {
          setSecond(value);
          setSecondErrors((current) => (field ? { ...current, [field]: undefined } : {}));
          if (!value) setSecondUnsafe(false);
        }} />
      {needsChangeClass && (
        <RadioList label={t("policies.changeClass")} value={changeClass ?? ""} isDisabled={busy}
          status={errors.changeClass ? { type: "error", message: errors.changeClass } : undefined}
          onChange={(value) => {
            setChangeClass(value as PolicyChange["changeClass"]);
            setErrors((current) => ({ ...current, changeClass: undefined, reason: undefined }));
          }}>
          <RadioListItem value="material" label={t("policies.material")} description={t("policies.materialChangeHint")} align="first-line" />
          <RadioListItem value="minor" label={t("policies.minor")} description={t("policies.minorChangeHint")} align="first-line" />
        </RadioList>
      )}
      {needsChangeClass && changeClass === "minor" && (
        <TextArea label={t("policies.reasonForAMinorChange")} value={reason} isDisabled={busy}
          onChange={(value) => { setReason(value); setErrors((current) => ({ ...current, reason: undefined })); }}
          onBlur={() => { if (!changeReason) setErrors((current) => ({ ...current, reason: t("policies.minorChangeRequired") })); }}
          status={errors.reason ? { type: "error", message: errors.reason } : undefined} />
      )}
    </FormDrawer>
  );
}
