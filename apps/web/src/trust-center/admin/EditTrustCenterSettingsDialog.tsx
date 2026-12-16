import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState, type RefObject } from "react";
import { useServerError, type FieldProblem } from "../../ui/feedback";
import { FaviconPreview, InlineRow } from "../../ui/layout";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { readFavicon } from "./faviconFile";
import {
  brandAccentLabels,
  type BrandAccent,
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
  brandAccent: BrandAccent | null;
  /** Omitted keeps the favicon; null removes it; a string is a new file, base64-encoded. */
  favicon?: string | null;
}

const NEUTRAL = "neutral";
const ACCENT_OPTIONS = [
  { value: NEUTRAL, label: "Neutral" },
  ...(Object.entries(brandAccentLabels) as [BrandAccent, string][]).map(([value, label]) => ({ value, label })),
];

function isBrandAccent(value: string): value is BrandAccent {
  return Object.hasOwn(brandAccentLabels, value);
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
 * DESIGN.md §1.6 / §4.9: FormDialog invoked from the Public page section on Trust Center to edit the
 * public heading, the optional summary, the accent and the favicon, saved through
 * `PUT /api/trust-center/settings`.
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
  const [accent, setAccent] = useState<string>(settings.brandAccent ?? NEUTRAL);
  const [file, setFile] = useState<File | null>(null);
  const [removeFavicon, setRemoveFavicon] = useState(false);
  const [fileProblem, setFileProblem] = useState<string>();
  const [reading, setReading] = useState(false);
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

  async function submit() {
    if (busy || reading) return;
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
    const brandAccent = isBrandAccent(accent) ? accent : null;
    let favicon: string | null | undefined = removeFavicon ? null : undefined;
    if (file) {
      setReading(true);
      const read = await readFavicon(file);
      setReading(false);
      if ("problem" in read) {
        setFileProblem(read.problem);
        return;
      }
      favicon = read.favicon;
    }
    onSubmit({
      title: trimmedTitle,
      summary: trimmedSummary || null,
      brandAccent,
      ...(favicon !== undefined ? { favicon } : {}),
    });
  }

  return (
    <FormDialog
      isOpen
      title="Edit public page"
      subtitle="How the public Trust Center introduces you and looks."
      submitLabel="Save changes"
      isSubmitting={busy || reading}
      error={serverError.shown || undefined}
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onClose={onClose}
      onSubmit={() => void submit()}
    >
      <TextInput
        label="Public heading"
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
        value={summary}
        rows={4}
        maxLength={TRUST_CENTER_SUMMARY_MAX_CHARS}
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
      <Selector
        label="Accent"
        description="Buttons, links and focus rings on the public page take this colour."
        options={ACCENT_OPTIONS}
        value={accent}
        onChange={(value) => setAccent(value ?? NEUTRAL)}
        isDisabled={busy}
      />
      <FileInput
        label="Favicon"
        description="A square PNG or ICO file up to 32 KB, shown in the browser tab."
        accept=".png,.ico,image/png,image/x-icon,image/vnd.microsoft.icon"
        mode="input"
        value={file}
        isOptional
        isDisabled={busy}
        onChange={(files) => {
          setFile(Array.isArray(files) ? files[0] ?? null : files);
          setRemoveFavicon(false);
          setFileProblem(undefined);
        }}
        status={fileProblem ? { type: "error", message: fileProblem } : undefined}
      />
      {settings.faviconUrl && !file && (
        <InlineRow>
          {removeFavicon
            ? <Text color="secondary">The favicon is removed when you save.</Text>
            : <><FaviconPreview src={settings.faviconUrl} alt="Current favicon" /><Text color="secondary">Current favicon</Text></>}
          <Button
            label={removeFavicon ? "Keep it" : "Remove"}
            variant="ghost"
            isDisabled={busy}
            onClick={() => setRemoveFavicon((current) => !current)}
          />
        </InlineRow>
      )}
    </FormDialog>
  );
}
