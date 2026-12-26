import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { Field } from "@astryxdesign/core/Field";
import { HStack } from "@astryxdesign/core/HStack";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { MarkdownText } from "./MarkdownEditorPreview";
import { lineOffset, markdownSections, tokenRanges, type MarkdownSection } from "./markdownSource";
import { countPlaceholders } from "../../shared/placeholders";
import "./fields.css";
import "./markdown.css";

type Mode = "write" | "preview";

/**
 * Scrolls a textarea so that `offset` sits on its first visible line. The height of the text before the offset is read
 * from the textarea itself, so wrapped lines count as the browser draws them. Measuring replaces the value for a moment,
 * which drops the selection: set the selection after.
 */
function scrollTextareaTo(textarea: HTMLTextAreaElement, offset: number) {
  const { value } = textarea;
  textarea.value = value.slice(0, offset);
  const before = textarea.scrollHeight;
  textarea.value = value;
  const lineHeight = Number.parseFloat(getComputedStyle(textarea).lineHeight) || 0;
  const paddingTop = Number.parseFloat(getComputedStyle(textarea).paddingTop) || 0;
  textarea.scrollTop = Math.max(0, before - paddingTop - lineHeight);
}

/**
 * A long Markdown text field, such as a policy body: Write shows the text field, Preview shows the text as it will read
 * (`MarkdownText`). Sections lists the text's headings and numbered section titles and moves to the one chosen, in
 * either mode. When placeholders are given, the ones still in the text are counted and Next placeholder selects the
 * next one in the text, so each can be replaced by typing over it; the preview marks them.
 *
 * The value is the text exactly as typed: nothing is converted when switching modes.
 */
export function MarkdownEditor({
  label,
  value,
  onChange,
  onBlur,
  rows = 12,
  isDisabled,
  status,
  placeholders = [],
  hasPlaceholderCount = true,
  switchAction,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  onBlur?: () => void;
  rows?: number;
  isDisabled?: boolean;
  status?: { type: "error" | "warning"; message?: string };
  /** Exact template placeholder strings; the ones still in the text are counted, found and marked. */
  placeholders?: readonly string[];
  /** False where the form already counts the placeholders and has a field for each (Start from a template). */
  hasPlaceholderCount?: boolean;
  /** A button that switches to another editor of the same text, on the label's line. */
  switchAction?: ReactNode;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [mode, setMode] = useState<Mode>("write");
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const previewRef = useRef<HTMLDivElement>(null);
  const writeHeight = useRef(0);
  const fieldId = useId();

  const sections = useMemo(() => markdownSections(value), [value]);
  const ranges = useMemo(() => tokenRanges(value, placeholders), [value, placeholders]);
  const placeholderCount = useMemo(() => countPlaceholders(ranges.map(({ start, end }) => value.slice(start, end))), [ranges, value]);

  // A field in error is shown in Write, where the message and the text it is about are.
  const isError = status?.type === "error";
  useEffect(() => {
    if (isError) setMode("write");
  }, [isError]);

  // The preview takes the text field's height as its least height, so switching never pulls the form up.
  useEffect(() => {
    const preview = previewRef.current;
    if (mode === "preview" && preview && writeHeight.current > 0) {
      preview.style.minBlockSize = `${writeHeight.current}px`;
    }
  }, [mode]);

  function changeMode(next: Mode) {
    if (next === mode) return;
    if (mode === "write" && textareaRef.current) {
      writeHeight.current = textareaRef.current.getBoundingClientRect().height;
    }
    setMode(next);
  }

  function revealInText(section: MarkdownSection) {
    const textarea = textareaRef.current;
    if (!textarea) return;
    const start = lineOffset(value, section.line);
    const end = value.indexOf("\n", start);
    textarea.focus({ preventScroll: true });
    scrollTextareaTo(textarea, start);
    textarea.setSelectionRange(start, end === -1 ? value.length : end);
    textarea.scrollIntoView({ block: "nearest" });
  }

  function revealInPreview(section: MarkdownSection) {
    const heading = previewRef.current?.querySelector<HTMLElement>(`[data-source-line="${section.line}"]`);
    if (!heading) return;
    heading.tabIndex = -1;
    heading.scrollIntoView({ block: "start" });
    heading.focus({ preventScroll: true });
  }

  // The menu gives focus back to its button as it closes, so the chosen section is shown once that is done.
  function goToSection(section: MarkdownSection) {
    requestAnimationFrame(() => requestAnimationFrame(() => {
      if (mode === "preview") revealInPreview(section);
      else revealInText(section);
    }));
  }

  function selectNextPlaceholder() {
    const textarea = textareaRef.current;
    if (ranges.length === 0) return;
    if (mode !== "write" || !textarea) {
      setMode("write");
      requestAnimationFrame(() => selectPlaceholderAfter(-1));
      return;
    }
    selectPlaceholderAfter(textarea.selectionEnd === textarea.selectionStart ? textarea.selectionStart - 1 : textarea.selectionStart);
  }

  function selectPlaceholderAfter(position: number) {
    const textarea = textareaRef.current;
    if (!textarea) return;
    const next = ranges.find(({ start }) => start > position) ?? ranges[0]!;
    textarea.focus({ preventScroll: true });
    scrollTextareaTo(textarea, next.start);
    textarea.setSelectionRange(next.start, next.end);
    textarea.scrollIntoView({ block: "nearest" });
  }

  // The editor sits in a field of its own, so it keeps the same width as the other fields of the form.
  return (
    <Field label={label} isLabelHidden isGroupLabel labelID={`${fieldId}-group`} inputID={`${fieldId}-text`}>
      <VStack gap={3}>
        <div className="oc-markdown-editor-bar">
          <Text as="span" type="label" weight="semibold" aria-hidden="true" className="oc-markdown-editor-label">{label}</Text>
          <HStack gap={1} vAlign="center" wrap="wrap" className="oc-markdown-editor-tools">
            {hasPlaceholderCount && placeholderCount > 0 && (
              <Button variant="ghost" size="sm" isDisabled={isDisabled}
                label={t("policies.placeholdersLeft", { count: placeholderCount, value: formatInlineCount(placeholderCount) })}
                tooltip={t("policies.editorNextPlaceholder")}
                onClick={selectNextPlaceholder} />
            )}
            {sections.length > 1 && (
              <DropdownMenu button={{ label: t("policies.editorSections"), variant: "ghost", size: "sm", isDisabled }} alignment="end">
                {sections.map((section) => (
                  <DropdownMenuItem key={section.line} label={section.label} onClick={() => goToSection(section)} />
                ))}
              </DropdownMenu>
            )}
          </HStack>
          {switchAction && <div className="oc-markdown-editor-switch">{switchAction}</div>}
          <div className="oc-markdown-editor-view">
            <SegmentedControl label={t("policies.editorMode")} size="sm" value={mode} isDisabled={isDisabled}
              onChange={(next) => changeMode(next === "preview" ? "preview" : "write")}>
              <SegmentedControlItem value="write" label={t("policies.editorWrite")} />
              <SegmentedControlItem value="preview" label={t("policies.editorPreview")} />
            </SegmentedControl>
          </div>
        </div>
        {mode === "write" ? (
          <TextArea ref={textareaRef} label={label} isLabelHidden value={value} rows={rows} isDisabled={isDisabled}
            onChange={(next) => onChange(next)} onBlur={() => onBlur?.()} status={status} />
        ) : (
          <div ref={previewRef} className="oc-markdown-preview" role="region" aria-label={t("policies.editorPreview")}>
            {value.trim() ? (
              <MarkdownText text={value} placeholders={placeholders} />
            ) : (
              <Text as="p" color="secondary">{t("policies.editorEmpty")}</Text>
            )}
          </div>
        )}
      </VStack>
    </Field>
  );
}
