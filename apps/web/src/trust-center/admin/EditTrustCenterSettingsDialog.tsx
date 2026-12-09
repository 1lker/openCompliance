import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState, type RefObject } from "react";
import { useServerError, type FieldProblem } from "../../ui/feedback";
import { FormDialog } from "../../ui/overlay/Dialogs";
import {
  TRUST_CENTER_SUMMARY_MAX_CHARS,
  TRUST_CENTER_TITLE_MAX_CHARS,
  type TrustCenterSettings,
} from "../types";

type Field = "title" | "summary";

interface FieldErrors {
  title?: string;
  summary?: string;
}

export interface EditTrustCenterSettingsInput {
  title: string;
  summary: string | null;
}

function validateTitle(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return "Enter a public heading.";
  if (/\p{Cc}/u.test(trimmed)) return "Remove control characters from the public heading.";
  if ([...trimmed].length > TRUST_CENTER_TITLE_MAX_CHARS) {
    return `Enter a public heading of up to ${TRUST_CENTER_TITLE_MAX_CHARS} characters.`;
  }
  return undefined;
}

function validateSummary(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  if (trimmed.includes("\0")) return "Remove control characters from the public summary.";
  if ([...trimmed].length > TRUST_CENTER_SUMMARY_MAX_CHARS) {
    return `Enter a public summary of up to ${TRUST_CENTER_SUMMARY_MAX_CHARS.toLocaleString("en")} characters.`;
  }
  return undefined;
}

function focusFirstInvalid(form: HTMLFormElement | null) {
  const target = form?.querySelector<HTMLElement>('[aria-invalid="true"]');
  if (!target) return;
  if (target.matches("input, textarea, select, button, [tabindex]")) {
    target.focus();
  } else {
    (target.querySelector<HTMLElement>("textarea, input, select, button") ?? target).focus();
  }
}

/**
 * DESIGN.md §1.6 / §4.9: two-field FormDialog invoked from the Trust Center MoreMenu to edit
 * the custom public heading and optional summary saved through `PUT /api/trust-center/settings`.
 */
export default function EditTrustCenterSettingsDialog({
  settings,
  busy,
  error,
  returnFocusFallbackRef,
  onClose,
  onSubmit,
}: {
  settings: TrustCenterSettings;
  busy: boolean;
  error: string;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void;
  onSubmit: (input: EditTrustCenterSettingsInput) => void;
}) {
  const [title, setTitle] = useState(settings.title);
  const [summary, setSummary] = useState(settings.summary ?? "");
  const [touchedTitle, setTouchedTitle] = useState(false);
  const [touchedSummary, setTouchedSummary] = useState(false);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [focusInvalid, setFocusInvalid] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const ignoringBlurRef = useRef(false);

  const firstProblem: FieldProblem<Field> | null = errors.title
    ? { field: "title", message: errors.title }
    : errors.summary
      ? { field: "summary", message: errors.summary }
      : null;
  const serverError = useServerError(error, firstProblem);

  useEffect(() => {
    const onPointerPress = (event: Event) => {
      const target = event.target instanceof Element ? event.target : null;
      ignoringBlurRef.current = Boolean(
        target
        && formRef.current?.contains(target)
        && target.closest("button"),
      );
    };
    const clearIgnore = () => {
      ignoringBlurRef.current = false;
    };
    document.addEventListener("pointerdown", onPointerPress, true);
    document.addEventListener("mousedown", onPointerPress, true);
    document.addEventListener("pointerup", clearIgnore, true);
    document.addEventListener("mouseup", clearIgnore, true);
    window.addEventListener("blur", clearIgnore);
    return () => {
      document.removeEventListener("pointerdown", onPointerPress, true);
      document.removeEventListener("mousedown", onPointerPress, true);
      document.removeEventListener("pointerup", clearIgnore, true);
      document.removeEventListener("mouseup", clearIgnore, true);
      window.removeEventListener("blur", clearIgnore);
    };
  }, []);

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(formRef.current);
  }, [focusInvalid]);

  function submit() {
    if (busy) return;
    const nextTitleError = validateTitle(title);
    const nextSummaryError = validateSummary(summary);
    if (nextTitleError || nextSummaryError) {
      setErrors({ title: nextTitleError, summary: nextSummaryError });
      setFocusInvalid((count) => count + 1);
      return;
    }
    setErrors({});
    serverError.submitted();
    const trimmedTitle = title.trim();
    const trimmedSummary = summary.trim();
    onSubmit({
      title: trimmedTitle,
      summary: trimmedSummary || null,
    });
  }

  return (
    <FormDialog
      isOpen
      title="Edit heading and summary"
      subtitle="Shown at the top of the public Trust Center page."
      submitLabel="Save changes"
      isSubmitting={busy}
      error={serverError.shown || undefined}
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onClose={onClose}
      onSubmit={submit}
    >
      <TextInput
        label="Public heading"
        description={`Up to ${TRUST_CENTER_TITLE_MAX_CHARS} characters.`}
        value={title}
        hasAutoFocus
        isDisabled={busy}
        onChange={(value) => {
          setTitle(value);
          setTouchedTitle(true);
          serverError.edited();
          if (errors.title) setErrors((current) => ({ ...current, title: undefined }));
        }}
        onBlur={() => {
          if (!ignoringBlurRef.current && (touchedTitle || errors.title)) {
            setErrors((current) => ({ ...current, title: validateTitle(title) }));
          }
        }}
        status={errors.title ? { type: "error", message: errors.title } : undefined}
      />
      <TextArea
        label="Public summary"
        description={`Optional introduction shown on the public Trust Center (up to ${TRUST_CENTER_SUMMARY_MAX_CHARS.toLocaleString("en")} characters). Leave blank to omit.`}
        value={summary}
        rows={4}
        isOptional
        isDisabled={busy}
        onChange={(value) => {
          setSummary(value);
          setTouchedSummary(true);
          serverError.edited();
          if (errors.summary) setErrors((current) => ({ ...current, summary: undefined }));
        }}
        onBlur={() => {
          if (!ignoringBlurRef.current && (touchedSummary || errors.summary)) {
            setErrors((current) => ({ ...current, summary: validateSummary(summary) }));
          }
        }}
        status={errors.summary ? { type: "error", message: errors.summary } : undefined}
      />
    </FormDialog>
  );
}
