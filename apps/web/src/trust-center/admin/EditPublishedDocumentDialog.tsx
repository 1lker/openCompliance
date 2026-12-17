import { formatCount } from "../../ui/format";
import { i18n } from "../../i18n";
import { useTranslation } from "react-i18next";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState, type RefObject } from "react";
import { useServerError, type FieldProblem } from "../../ui/feedback";
import { FormDialog } from "../../ui/overlay/Dialogs";
import {
  TRUST_CENTER_SUMMARY_MAX_CHARS,
  TRUST_CENTER_TITLE_MAX_CHARS,
  type TrustCenterDocument,
  type TrustCenterDocumentAccess,
} from "../types";

const translate = i18n.getFixedT(null, "trust-center");

type Field = "publicTitle" | "publicSummary";

interface FieldErrors {
  publicTitle?: string;
  publicSummary?: string;
}

export interface EditPublishedDocumentInput {
  publicTitle: string;
  publicSummary: string | null;
  /** Present only when the operator changed who can download the document. */
  access?: TrustCenterDocumentAccess;
}

function validatePublicTitle(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return translate("validation.title");
  if (/\p{Cc}/u.test(trimmed)) return translate("validation.titleCharacters");
  if ([...trimmed].length > TRUST_CENTER_TITLE_MAX_CHARS) {
    return translate("validation.titleMax", { max: formatCount(TRUST_CENTER_TITLE_MAX_CHARS) });
  }
  return undefined;
}

function validatePublicSummary(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  if (trimmed.includes("\0")) return translate("validation.summaryCharacters");
  if ([...trimmed].length > TRUST_CENTER_SUMMARY_MAX_CHARS) {
    return translate("validation.summaryMax", { max: formatCount(TRUST_CENTER_SUMMARY_MAX_CHARS) });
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
 * DESIGN.md §1.6: two-field FormDialog for editing a published Trust Center document's public
 * title and optional summary in place without withdrawing it.
 */
export default function EditPublishedDocumentDialog({
  document: publishedDoc,
  busy,
  error,
  returnFocusFallbackRef,
  onClose,
  onSubmit,
}: {
  document: TrustCenterDocument;
  busy: boolean;
  error: string;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void;
  onSubmit: (input: EditPublishedDocumentInput) => void;
}) {
  const { t } = useTranslation("trust-center");
  const [publicTitle, setPublicTitle] = useState(publishedDoc.publicTitle);
  const [publicSummary, setPublicSummary] = useState(publishedDoc.publicSummary ?? "");
  const [documentAccess, setDocumentAccess] = useState<TrustCenterDocumentAccess>(publishedDoc.access ?? "public");
  const [touchedTitle, setTouchedTitle] = useState(false);
  const [touchedSummary, setTouchedSummary] = useState(false);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [focusInvalid, setFocusInvalid] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const ignoringBlurRef = useRef(false);

  const firstProblem: FieldProblem<Field> | null = errors.publicTitle
    ? { field: "publicTitle", message: errors.publicTitle }
    : errors.publicSummary
      ? { field: "publicSummary", message: errors.publicSummary }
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
    const nextTitleError = validatePublicTitle(publicTitle);
    const nextSummaryError = validatePublicSummary(publicSummary);
    if (nextTitleError || nextSummaryError) {
      setErrors({ publicTitle: nextTitleError, publicSummary: nextSummaryError });
      setFocusInvalid((count) => count + 1);
      return;
    }
    setErrors({});
    serverError.submitted();
    const trimmedTitle = publicTitle.trim();
    const trimmedSummary = publicSummary.trim();
    onSubmit({
      publicTitle: trimmedTitle,
      publicSummary: trimmedSummary || null,
      ...(documentAccess !== (publishedDoc.access ?? "public") ? { access: documentAccess } : {}),
    });
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={t("document.edit")}
      subtitle={t("document.subtitle", { title: publishedDoc.documentTitle, version: formatCount(publishedDoc.documentVersion) })}
      submitLabel={t("save")}
      isSubmitting={busy}
      error={serverError.shown || undefined}
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onClose={onClose}
      onSubmit={submit}
    >
      <TextInput
        label={t("document.title")}
        value={publicTitle}
        hasAutoFocus
        isDisabled={busy}
        onChange={(value) => {
          setPublicTitle(value);
          setTouchedTitle(true);
          serverError.edited();
          if (errors.publicTitle) setErrors((current) => ({ ...current, publicTitle: undefined }));
        }}
        onBlur={() => {
          if (!ignoringBlurRef.current && (touchedTitle || errors.publicTitle)) {
            setErrors((current) => ({ ...current, publicTitle: validatePublicTitle(publicTitle) }));
          }
        }}
        status={errors.publicTitle ? { type: "error", message: errors.publicTitle } : undefined}
      />
      <TextArea
        label={t("document.summary")}
        value={publicSummary}
        rows={4}
        maxLength={TRUST_CENTER_SUMMARY_MAX_CHARS}
        isOptional
        isDisabled={busy}
        onChange={(value) => {
          setPublicSummary(value);
          setTouchedSummary(true);
          serverError.edited();
          if (errors.publicSummary) setErrors((current) => ({ ...current, publicSummary: undefined }));
        }}
        onBlur={() => {
          if (!ignoringBlurRef.current && (touchedSummary || errors.publicSummary)) {
            setErrors((current) => ({ ...current, publicSummary: validatePublicSummary(publicSummary) }));
          }
        }}
        status={errors.publicSummary ? { type: "error", message: errors.publicSummary } : undefined}
      />
      <RadioList
        label={t("document.who")}
        value={documentAccess}
        isDisabled={busy}
        onChange={(value) => setDocumentAccess(value as TrustCenterDocumentAccess)}
      >
        <RadioListItem value="public" label={t("document.anyone")} description={t("document.direct")} />
        <RadioListItem
          value="on_request"
          label={t("document.request")}
          description={t("document.existing")}
        />
      </RadioList>
    </FormDialog>
  );
}
