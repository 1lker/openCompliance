import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { FieldStatus } from "@astryxdesign/core/FieldStatus";
import { Text } from "@astryxdesign/core/Text";
import { EditorContent, useEditor, useEditorState } from "@tiptap/react";
import { Decoration, DecorationSet } from "@tiptap/pm/view";
import type { Node } from "@tiptap/pm/model";
import { useEffect, useId, useState } from "react";
import type { WorkspaceAccess } from "../../api";
import { countPlaceholders } from "../../shared/placeholders";
import { MarkdownEditor } from "./MarkdownEditor";
import { tokenRanges } from "./markdownSource";
import { extensions, openMarkdown, writeMarkdown } from "./policyMarkdown";
import { PolicyToolbar } from "./PolicyToolbar";
import { mentionAtCursor, PolicyMentions } from "./PolicyMentions";
import { PolicyEditorStyles } from "./PolicyEditorStyles";

type Props = Pick<Parameters<typeof MarkdownEditor>[0], "value" | "onChange" | "onBlur" | "isDisabled" | "placeholders" | "status"> & {
  access: WorkspaceAccess;
  onUnsafe: (unsafe: boolean) => void;
  /** Names the text when a form holds more than one; "Policy text" otherwise. */
  label?: string;
};

function locations(doc: Node, placeholders: readonly string[]) {
  const tokens: { from: number; to: number }[] = [];
  const headings: { title: string; pos: number }[] = [];
  doc.descendants((node, pos) => {
    if (node.type.name === "heading") headings.push({ title: node.textContent, pos: pos + 1 });
    if (node.text && placeholders.length) {
      for (const { start, end } of tokenRanges(node.text, placeholders)) tokens.push({ from: pos + start, to: pos + end });
    }
  });
  return { tokens, headings };
}

export default function PolicyEditor(props: Props) {
  const { t } = useTranslation("policies-risks-checks");
  const [source, setSource] = useState(false);
  return source ? (
    <MarkdownEditor {...props} label={props.label ?? t("policies.policyText")}
      switchAction={<Button variant="secondary" size="sm" label={t("policies.editorVisual")} isDisabled={props.isDisabled} onClick={() => setSource(false)} />} />
  ) : <VisualEditor {...props} showSource={() => setSource(true)} />;
}

function VisualEditor({ value, onChange, onUnsafe, isDisabled, onBlur, status, placeholders = [], access, showSource, label: given }: Props & {
  showSource: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const label = given ?? t("policies.policyText");
  const [initial] = useState(() => ({ value, doc: openMarkdown(value) }));
  const [unsafe, setUnsafe] = useState(false);
  // In a page drawer the formatting bar is held at the top of the scrolling page and the member list at its bottom:
  // the caret, a section jumped to and the next placeholder stop clear of both.
  const [scrollClearance] = useState(() => {
    const height = window.innerHeight;
    return { top: Math.min(96, Math.round(height * 0.15)), bottom: Math.round(height * 0.25), left: 0, right: 0 };
  });
  const editor = useEditor({
    extensions,
    content: initial.doc ?? "",
    editable: !isDisabled,
    shouldRerenderOnTransaction: false,
    editorProps: {
      scrollMargin: scrollClearance,
      scrollThreshold: scrollClearance,
      attributes: { role: "textbox", "aria-label": label, "aria-multiline": "true", spellcheck: "true" },
      decorations: ({ doc }) => DecorationSet.create(doc, locations(doc, placeholders).tokens.map(({ from, to }) =>
        Decoration.inline(from, to, { class: "oc-placeholder-mark" }))),
    },
    onUpdate: ({ editor }) => {
      if (!initial.doc) return;
      const next = writeMarkdown(editor.state.doc, initial.doc, initial.value);
      setUnsafe(next === null);
      onUnsafe(next === null);
      if (next !== null) onChange(next);
    },
  });
  // Ignore menu positioning and other metadata-only transactions.
  useEditorState({
    editor,
    selector: ({ editor }) => ({
      doc: editor.state.doc, selection: editor.state.selection, marks: editor.state.storedMarks, focused: editor.isFocused,
    }),
    equalityFn: (a, b) => !!b && a.doc === b.doc && a.selection.eq(b.selection) && a.marks === b.marks && a.focused === b.focused,
  });
  useEffect(() => { editor.setEditable(!isDisabled, false); }, [editor, isDisabled]);
  // The writing area is no input, so it is tied to its message by hand: a refused save moves focus here.
  const statusId = useId();
  const hasMessage = Boolean(status?.message);
  useEffect(() => {
    if (!hasMessage) return;
    const area = editor.view.dom;
    area.setAttribute("aria-invalid", "true");
    area.setAttribute("aria-describedby", statusId);
    return () => {
      area.removeAttribute("aria-invalid");
      area.removeAttribute("aria-describedby");
    };
  }, [editor, hasMessage, statusId]);

  if (!initial.doc) return (
    <>
      <Text as="p" color="secondary">{t("policies.editorSourceHint")}</Text>
      <MarkdownEditor label={label} value={value} onChange={onChange} onBlur={onBlur} isDisabled={isDisabled}
        status={status} placeholders={placeholders} />
    </>
  );
  const { tokens, headings } = locations(editor.state.doc, placeholders);
  const placeholderCount = countPlaceholders(tokens.map(({ from, to }) => editor.state.doc.textBetween(from, to)));
  const mention = editor.isFocused ? mentionAtCursor(editor) : undefined;
  return (
    <div className="pe-field" inert={isDisabled} onBlur={event => {
      if (!event.currentTarget.contains(event.relatedTarget)) onBlur?.();
    }}>
      <PolicyEditorStyles />
      <div className="pe-label">
        <Text as="span" type="label" weight="semibold">{label}</Text>
        {tokens.length > 0 && (
          <Button variant="ghost" size="sm" label={t("policies.placeholdersLeft", { count: placeholderCount, value: formatInlineCount(placeholderCount) })}
            onClick={() => editor.chain().focus().setTextSelection(
              tokens.find(token => token.from >= editor.state.selection.to) ?? tokens[0]!,
            ).scrollIntoView().run()} />
        )}
        {headings.length > 0 && (
          <DropdownMenu button={{ label: t("policies.editorSections"), variant: "ghost", size: "sm" }} alignment="end">
            {headings.map(({ title, pos }) => <DropdownMenuItem key={pos} label={title || t("policies.editorUntitled")}
              onClick={() => editor.chain().focus().setTextSelection(pos).scrollIntoView().run()} />)}
          </DropdownMenu>
        )}
        <Button variant="secondary" size="sm" label={t("policies.editorMarkdown")} isDisabled={unsafe} onClick={showSource} />
      </div>
      <div className="pe-paper">
        <PolicyToolbar editor={editor} />
        <EditorContent editor={editor} className="pe-body" />
        {mention !== undefined && <PolicyMentions key={mention} query={mention} editor={editor} access={access} />}
      </div>
      {unsafe ? <div className="pe-error" role="status">{t("policies.editorUnsafe")}</div>
        : status?.message && <FieldStatus id={statusId} type={status.type} variant="detached" message={status.message} />}
    </div>
  );
}
