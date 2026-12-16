import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { lazy, Suspense, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { normalizePolicyDraft, normalizePolicyReason, type PolicyChange, type PolicyDraft, type PolicyRevision } from "./transport";
import { LONG_CONTENT_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";

const PolicyEditor = lazy(() => import("../ui/forms/PolicyEditor"));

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
  const initialChangeClass = mode === "edit" ? initial?.change?.class : undefined;
  const initialChangeReason = mode === "edit" ? (initial?.change?.reason ?? "") : "";
  const [title, setTitle] = useState(initial?.title ?? "");
  const [unsafe, setUnsafe] = useState(false);
  const [content, setContent] = useState(initial?.content ?? "");
  const [changeClass, setChangeClass] = useState<PolicyChange["changeClass"] | undefined>(initialChangeClass);
  const [reason, setReason] = useState(initialChangeReason);
  const [errors, setErrors] = useState<Errors>({});

  const titleValid = Boolean(normalizePolicyDraft(title, "x"));
  const contentValid = Boolean(normalizePolicyDraft("x", content));
  const changeReason = normalizePolicyReason(reason);
  const needsChangeClass = Boolean(initial) && requiresChangeClass;
  const disabledReason = unsafe ? "Resolve the formatting issue before saving." : !titleValid
    ? (title.trim() ? `Enter a title of up to ${TITLE_MAX} characters.` : "Enter a policy title.")
    : !contentValid
      ? (content.trim() ? `Enter policy text of up to ${LONG_CONTENT_MAX.toLocaleString("en")} characters.` : "Enter policy text.")
      : needsChangeClass && !changeClass
        ? "Choose whether this is a material or minor change."
        : needsChangeClass && changeClass === "minor" && !changeReason
          ? (reason.trim() ? `Enter a reason of up to ${TEXT_MAX.toLocaleString("en")} characters.` : "Enter why this minor change needs no new acknowledgement.")
          : undefined;

  function submit() {
    if (unsafe) return;
    const found: Errors = {};
    if (!titleValid) found.title = `Enter a title of up to ${TITLE_MAX} characters.`;
    if (!contentValid) found.content = `Enter policy text of up to ${LONG_CONTENT_MAX.toLocaleString("en")} characters.`;
    if (needsChangeClass && !changeClass) found.changeClass = "Choose whether this is a material or minor change.";
    else if (needsChangeClass && changeClass === "minor" && !changeReason) found.reason = "Enter why this minor change needs no new acknowledgement.";
    setErrors(found);
    const draft = normalizePolicyDraft(title, content);
    if (draft && Object.keys(found).length === 0) {
      onSave(
        draft,
        needsChangeClass && changeClass
          ? { changeClass, changeReason: changeClass === "minor" ? (changeReason ?? null) : null }
          : undefined,
      );
    }
  }

  const drawerTitle = mode === "edit"
    ? "Edit draft"
    : mode === "revise"
      ? "New draft revision"
      : "New policy";

  return (
    <FormDrawer title={drawerTitle} size="wide"
      submitLabel="Save draft" isSubmitting={busy} error={error} disabledReason={disabledReason} onSubmit={submit} onClose={onCancel}
      returnFocusFallbackRef={returnFocusFallbackRef}
      isDirty={
        unsafe || title !== (initial?.title ?? "")
        || content !== (initial?.content ?? "")
        || changeClass !== initialChangeClass
        || reason !== initialChangeReason
      }>
      <TextInput label="Policy title" value={title} isDisabled={busy}
        onChange={(value) => { setTitle(value); setErrors((current) => ({ ...current, title: undefined })); }}
        onBlur={() => { if (!titleValid) setErrors((current) => ({ ...current, title: `Enter a title of up to ${TITLE_MAX} characters.` })); }}
        status={errors.title ? { type: "error", message: errors.title } : undefined} />
      <Suspense fallback={<InlineTextSkeleton label="Loading policy editor" />}>
        <PolicyEditor access={access} onUnsafe={setUnsafe} value={content} isDisabled={busy} placeholders={placeholders}
          onChange={(value) => { setContent(value); setErrors((current) => ({ ...current, content: undefined })); }}
          onBlur={() => { if (!contentValid) setErrors((current) => ({ ...current, content: `Enter policy text of up to ${LONG_CONTENT_MAX.toLocaleString("en")} characters.` })); }}
          status={errors.content ? { type: "error", message: errors.content } : undefined} />
      </Suspense>
      {needsChangeClass && (
        <RadioList label="Change class" value={changeClass ?? ""} isDisabled={busy}
          status={errors.changeClass ? { type: "error", message: errors.changeClass } : undefined}
          onChange={(value) => {
            setChangeClass(value as PolicyChange["changeClass"]);
            setErrors((current) => ({ ...current, changeClass: undefined, reason: undefined }));
          }}>
          <RadioListItem value="material" label="Material" description="People must acknowledge the new revision." align="first-line" />
          <RadioListItem value="minor" label="Minor" description="Wording or formatting only; a reason is required." align="first-line" />
        </RadioList>
      )}
      {needsChangeClass && changeClass === "minor" && (
        <TextArea label="Reason for a minor change" value={reason} isDisabled={busy}
          onChange={(value) => { setReason(value); setErrors((current) => ({ ...current, reason: undefined })); }}
          onBlur={() => { if (!changeReason) setErrors((current) => ({ ...current, reason: "Enter why this minor change needs no new acknowledgement." })); }}
          status={errors.reason ? { type: "error", message: errors.reason } : undefined} />
      )}
    </FormDrawer>
  );
}
