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
import { WrittenText } from "../ui/WrittenText";
import { changedLines } from "../shared/savedChanges";
import { TextChanges } from "./PolicyComparison";
import { normalizePolicyDraft, normalizePolicyReason, type PolicyChange, type PolicyComparison, type PolicyDraft, type PolicyRevision } from "./transport";
import { LONG_CONTENT_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";

const PolicyEditor = lazy(() => import("../ui/forms/PolicyEditor"));

type Fields = { title: string; content: string; changeClass: PolicyChange["changeClass"] | undefined; reason: string };

type Errors = { title?: string; content?: string; changeClass?: string; reason?: string };

/** What someone else changed in the text; the whole text when only its formatting or the order of its lines differs. */
function SavedTextChanges({ label, opened, saved }: { label: string; opened: string; saved: string }) {
  const { added, removed } = changedLines(opened, saved);
  if (!added && !removed) return <WrittenText as="p">{saved}</WrittenText>;
  const changes: PolicyComparison["changes"] = [];
  if (removed) changes.push({ kind: "removed", text: removed });
  if (added) changes.push({ kind: "added", text: added });
  return <TextChanges label={label} changes={changes} />;
}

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
  /** The text as the form was opened on it, to tell which lines someone else changed. */
  const openedContent = useRef(content);
  /** The editor reads its text once, so a text taken over from a newer save needs a new editor. */
  const [editorKey, setEditorKey] = useState(0);

  const titleValid = Boolean(normalizePolicyDraft(title, "x"));
  const contentValid = Boolean(normalizePolicyDraft("x", content));
  const changeReason = normalizePolicyReason(reason);
  const needsChangeClass = Boolean(initial) && requiresChangeClass;

  const savedContent = initial?.content ?? "";
  const newer = useNewerRecord<Fields>({
    // A draft is also saved in place and sent on under the same revision number.
    record: initial && { revision: `${initial.revision}.${initial.draftEdits}.${initial.state}` },
    valuesOf: () => ({ title: initial?.title ?? "", content: savedContent, changeClass: initialChangeClass, reason: initialChangeReason }),
    draft: { title, content, changeClass, reason },
    fields: [
      { key: "title", label: t("policies.policyTitle"), show: (values) => values.title },
      {
        key: "content",
        label: t("policies.policyText"),
        isWhole: true,
        // The person's own text is in the editor below; only what someone else wrote is shown here.
        show: (values) => values.content === savedContent
          ? <SavedTextChanges label={t("policies.policyText")} opened={openedContent.current} saved={savedContent} />
          : null,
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
      openedContent.current = savedContent;
      setTitle(merged.title);
      setChangeClass(merged.changeClass);
      setReason(merged.reason);
      if (merged.content !== content) {
        setContent(merged.content);
        setEditorKey((key) => key + 1);
      }
      setErrors({});
    },
    isBusy: busy,
    hasError: error !== "",
    resend: submit,
  });

  function submit() {
    if (unsafe) return;
    const found: Errors = {};
    if (!titleValid) found.title = title.trim() ? t("policies.titleLimit", { limit: formatInlineCount(TITLE_MAX) }) : t("policies.enterAPolicyTitle");
    if (!contentValid) found.content = content.trim() ? t("policies.contentLimit", { limit: formatNumber(LONG_CONTENT_MAX) }) : t("policies.enterPolicyText");
    if (needsChangeClass && !changeClass) found.changeClass = t("policies.chooseChangeClass");
    else if (needsChangeClass && changeClass === "minor" && !changeReason) {
      found.reason = reason.trim() ? t("policies.reasonLimit", { limit: formatNumber(TEXT_MAX) }) : t("policies.minorChangeRequired");
    }
    setErrors(found);
    const draft = normalizePolicyDraft(title, content);
    if (draft && Object.keys(found).length === 0) {
      newer.onSave();
      onSave(
        draft,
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
      submitLabel={t("policies.saveDraft")} isSubmitting={busy} error={error} disabledReason={unsafe ? t("policies.resolveFormatting") : undefined} onSubmit={submit} onClose={onCancel}
      returnFocusFallbackRef={returnFocusFallbackRef}
      isDirty={
        unsafe || title !== (initial?.title ?? "")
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
