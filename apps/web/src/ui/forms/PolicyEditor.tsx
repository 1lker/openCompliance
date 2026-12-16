import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { Text } from "@astryxdesign/core/Text";
import { EditorContent, useEditor, useEditorState } from "@tiptap/react";
import { Decoration, DecorationSet } from "@tiptap/pm/view";
import type { Node } from "@tiptap/pm/model";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../../api";
import { MarkdownEditor } from "./MarkdownEditor";
import { tokenRanges } from "./markdownSource";
import { extensions, openMarkdown, writeMarkdown } from "./policyMarkdown";
import { PolicyToolbar } from "./PolicyToolbar";
import { mentionAtCursor, PolicyMentions } from "./PolicyMentions";
import { PolicyEditorStyles } from "./PolicyEditorStyles";

type Props = Pick<Parameters<typeof MarkdownEditor>[0], "value" | "onChange" | "onBlur" | "isDisabled" | "placeholders" | "status"> & {
  access: WorkspaceAccess;
  onUnsafe: (unsafe: boolean) => void;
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
  const [source, setSource] = useState(false);
  return source ? (
    <>
      <Button variant="secondary" label="Visual editor" isDisabled={props.isDisabled} onClick={() => setSource(false)} />
      <MarkdownEditor {...props} label="Policy text" />
    </>
  ) : <VisualEditor {...props} showSource={() => setSource(true)} />;
}

function VisualEditor({ value, onChange, onUnsafe, isDisabled, onBlur, status, placeholders = [], access, showSource }: Props & {
  showSource: () => void;
}) {
  const [initial] = useState(() => ({ value, doc: openMarkdown(value) }));
  const [unsafe, setUnsafe] = useState(false);
  const editor = useEditor({
    extensions,
    content: initial.doc ?? "",
    editable: !isDisabled,
    shouldRerenderOnTransaction: false,
    editorProps: {
      attributes: { role: "textbox", "aria-label": "Policy text", "aria-multiline": "true", spellcheck: "true" },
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

  if (!initial.doc) return (
    <>
      <Text as="p" color="secondary">This draft uses formatting that needs Markdown to preserve it.</Text>
      <MarkdownEditor label="Policy text" value={value} onChange={onChange} onBlur={onBlur} isDisabled={isDisabled}
        status={status} placeholders={placeholders} />
    </>
  );
  const { tokens, headings } = locations(editor.state.doc, placeholders);
  const mention = editor.isFocused ? mentionAtCursor(editor) : undefined;
  return (
    <div className="pe-field" inert={isDisabled} onBlur={event => {
      if (!event.currentTarget.contains(event.relatedTarget)) onBlur?.();
    }}>
      <PolicyEditorStyles />
      <div className="pe-label">
        <Text as="span" type="label" weight="semibold">Policy text</Text>
        {tokens.length > 0 && (
          <Button variant="ghost" size="sm" label={`${tokens.length} placeholder${tokens.length === 1 ? "" : "s"} left`}
            onClick={() => editor.chain().focus().setTextSelection(
              tokens.find(token => token.from >= editor.state.selection.to) ?? tokens[0]!,
            ).scrollIntoView().run()} />
        )}
        {headings.length > 0 && (
          <DropdownMenu button={{ label: "Sections", variant: "ghost", size: "sm" }} alignment="end">
            {headings.map(({ title, pos }) => <DropdownMenuItem key={pos} label={title || "Untitled"}
              onClick={() => editor.chain().focus().setTextSelection(pos).scrollIntoView().run()} />)}
          </DropdownMenu>
        )}
        <Button variant="secondary" size="sm" label="Markdown" isDisabled={unsafe} onClick={showSource} />
      </div>
      <div className="pe-paper">
        <PolicyToolbar editor={editor} />
        <EditorContent editor={editor} className="pe-body" />
        {mention !== undefined && <PolicyMentions key={mention} query={mention} editor={editor} access={access} />}
      </div>
      {(unsafe || status) && <div className="pe-error" role="status">{unsafe
        ? "Markdown can’t preserve this formatting. Undo the last change or simplify it before saving."
        : status?.message}</div>}
    </div>
  );
}
