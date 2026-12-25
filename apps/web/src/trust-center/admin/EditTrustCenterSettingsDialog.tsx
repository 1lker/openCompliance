import { formatCount } from "../../ui/format";
import { i18n } from "../../i18n";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState, type RefObject } from "react";
import { useServerError, type FieldProblem } from "../../ui/feedback";
import { publicAccentSwatch } from "../../appearance";
import { ChoiceCards } from "../../ui/forms/ChoiceCards";
import { FaviconPreview, InlineRow, PublicDesignThumb } from "../../ui/layout";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { useOpenedSettings, type SaveOverRead } from "./useOpenedSettings";
import { readFavicon } from "./faviconFile";
import {
  brandAccentLabels,
  type BrandAccent,
  pageDesignLabels,
  type PageDesign,
  TRUST_CENTER_SUMMARY_MAX_CHARS,
  TRUST_CENTER_TITLE_MAX_CHARS,
  type TrustCenterOverview,
} from "../types";
import { focusFirstInvalid } from "../../shared/formFocus";

const translate = i18n.getFixedT(null, "trust-center");

type Field = "title" | "summary";

interface FieldErrors {
  title?: string;
  summary?: string;
}

export interface EditTrustCenterSettingsInput {
  title: string;
  summary: string | null;
  brandAccent: BrandAccent | null;
  design: PageDesign;
  /** Omitted keeps the favicon; null removes it; a string is a new file, base64-encoded. */
  favicon?: string | null;
}

const NEUTRAL = "neutral";

/** The form's values; the favicon as the address it is served at, a file just chosen by its name, or none. */
type FormState = {
  title: string;
  summary: string;
  accent: string;
  design: PageDesign;
  favicon: { url: string } | { file: string } | null;
};

function formState({ settings }: TrustCenterOverview): FormState {
  return {
    title: settings.title,
    summary: settings.summary ?? "",
    accent: settings.brandAccent ?? NEUTRAL,
    design: settings.design,
    favicon: settings.faviconUrl ? { url: settings.faviconUrl } : null,
  };
}
const ACCENT_OPTIONS = [
  { value: NEUTRAL, label: "accent.neutral" },
  ...(Object.entries(brandAccentLabels) as [BrandAccent, string][]).map(([value, label]) => ({ value, label })),
];

const DESIGN_OPTIONS = (Object.entries(pageDesignLabels) as [PageDesign, string][]).map(([value, label]) => ({ value, label }));

function isBrandAccent(value: string): value is BrandAccent {
  return Object.hasOwn(brandAccentLabels, value);
}

function validateTitle(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return translate("validation.heading");
  if (/\p{Cc}/u.test(trimmed)) return translate("validation.headingCharacters");
  if ([...trimmed].length > TRUST_CENTER_TITLE_MAX_CHARS) {
    return translate("validation.headingMax", { max: formatCount(TRUST_CENTER_TITLE_MAX_CHARS) });
  }
  return undefined;
}

function validateSummary(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  if (trimmed.includes("\0")) return translate("validation.summaryCharacters");
  if ([...trimmed].length > TRUST_CENTER_SUMMARY_MAX_CHARS) {
    return translate("validation.summaryMax", { max: formatCount(TRUST_CENTER_SUMMARY_MAX_CHARS) });
  }
  return undefined;
}

/**
 * DESIGN.md §1.6 / §4.9: FormDialog invoked from the Public page section on Trust Center to edit the
 * public heading, the optional summary, the design (choice cards with a picture of each), the accent and the favicon,
 * saved through
 * `PUT /api/trust-center/settings`.
 */
export default function EditTrustCenterSettingsDialog({
  overview,
  suggestedTitle,
  busy,
  error,
  returnFocusFallbackRef,
  onClose,
  onSubmit,
}: {
  /** The Trust Center as it was when the form opened. */
  overview: TrustCenterOverview;
  /** A heading to offer in place of the saved one: nothing is saved until the person saves the form. */
  suggestedTitle?: string;
  busy: boolean;
  error: string;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void;
  onSubmit: SaveOverRead<EditTrustCenterSettingsInput>;
}) {
  const { t } = useTranslation("trust-center");
  const { settings } = overview;
  const [title, setTitle] = useState(suggestedTitle ?? settings.title);
  const [summary, setSummary] = useState(settings.summary ?? "");
  const [accent, setAccent] = useState<string>(settings.brandAccent ?? NEUTRAL);
  const [design, setDesign] = useState<PageDesign>(settings.design);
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

  const form = useOpenedSettings<FormState>(overview, {
    values: formState,
    fields: () => [
      { key: "title", label: t("page.heading"), show: (values) => values.title },
      { key: "summary", label: t("document.summary"), show: (values) => values.summary || t("page.empty") },
      { key: "design", label: t("page.design"), show: (values) => t(pageDesignLabels[values.design]) },
      {
        key: "accent",
        label: t("page.accent"),
        show: (values) => t(ACCENT_OPTIONS.find((option) => option.value === values.accent)?.label ?? "accent.neutral"),
      },
      {
        key: "favicon",
        label: t("page.icon"),
        show: ({ favicon: icon }) => {
          if (!icon) return t("page.default");
          return "file" in icon ? icon.file : <FaviconPreview src={icon.url} alt={t("page.current")} />;
        },
      },
    ],
    apply: (merged) => {
      setTitle(merged.title);
      setSummary(merged.summary);
      setAccent(merged.accent);
      setDesign(merged.design);
    },
  });
  const savedFavicon = form.read.settings.faviconUrl;

  const firstProblem: FieldProblem<Field> | null = errors.title
    ? { field: "title", message: errors.title }
    : errors.summary
      ? { field: "summary", message: errors.summary }
      : null;
  const serverError = useServerError(error || form.error, firstProblem);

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
    form.clearChanges();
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
    void form.save(
      {
        title: trimmedTitle,
        summary: trimmedSummary,
        accent,
        design,
        favicon: file ? { file: file.name } : removeFavicon || !savedFavicon ? null : { url: savedFavicon },
      },
      {
        title: trimmedTitle,
        summary: trimmedSummary || null,
        brandAccent,
        design,
        ...(favicon !== undefined ? { favicon } : {}),
      },
      onSubmit,
    );
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={t("page.edit")}
      subtitle={t("page.hint")}
      submitLabel={t("save")}
      isSubmitting={busy || reading}
      error={serverError.shown || undefined}
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onClose={onClose}
      onSubmit={() => void submit()}
    >
      {form.changes.length > 0 && <SavedChangesNotice changes={form.changes} />}
      <TextInput
        label={t("page.heading")}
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
        label={t("document.summary")}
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
      <ChoiceCards
        isField
        label={t("page.design")}
        labelTooltip={t("page.designHint")}
        choices={DESIGN_OPTIONS.map(({ value, label }) => ({ value, label: t(label) }))}
        value={design}
        onChange={setDesign}
        isDisabled={busy}
        render={(choice) => <PublicDesignThumb design={choice.value} accent={publicAccentSwatch(accent)} />}
      />
      <Selector
        label={t("page.accent")}
        labelTooltip={t("page.colour")}
        options={ACCENT_OPTIONS.map(({ value, label }) => ({ value, label: t(label) }))}
        value={accent}
        onChange={(value) => setAccent(value ?? NEUTRAL)}
        isDisabled={busy}
      />
      <FileInput
        label={t("page.icon")}
        labelTooltip={t("page.iconHint")}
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
      {savedFavicon && !file && (
        <InlineRow>
          {removeFavicon
            ? <Text color="secondary">{t("page.removing")}</Text>
            : <><FaviconPreview src={savedFavicon} alt={t("page.current")} /><Text color="secondary">{t("page.current")}</Text></>}
          <Button
            label={removeFavicon ? t("page.keep") : t("remove")}
            variant="ghost"
            isDisabled={busy}
            onClick={() => setRemoveFavicon((current) => !current)}
          />
        </InlineRow>
      )}
    </FormDialog>
  );
}
