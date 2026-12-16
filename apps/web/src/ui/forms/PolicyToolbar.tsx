import { DropdownMenu, DropdownMenuDivider, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { Editor } from "@tiptap/react";
import { BubbleMenu } from "@tiptap/react/menus";
import { AtSign, Bold, Check, Code, Italic, Link2, Link2Off, List, ListOrdered,
  Redo2, Table2, Undo2, X, type LucideIcon } from "lucide-react";
import { useState } from "react";
import { safeLink } from "./policyMarkdown";

const bubbleOptions = { placement: "top", offset: 8 } as const;

function Tool({ label, icon: Icon, action, active, disabled }: {
  label: string; icon: LucideIcon; action: () => void; active?: boolean; disabled?: boolean;
}) {
  return (
    <button type="button" title={label} aria-label={label} aria-pressed={active} disabled={disabled}
      onMouseDown={event => event.preventDefault()} onClick={action}>
      <Icon size={16} strokeWidth={1.8} aria-hidden />
    </button>
  );
}

function TableTools({ editor }: { editor: Editor }) {
  return (
    <DropdownMenu button={{ label: "Table", variant: "ghost", size: "sm" }}>
      <DropdownMenuItem label="Insert row above" isDisabled={editor.isActive("tableHeader")}
        onClick={() => editor.chain().focus().addRowBefore().run()} />
      <DropdownMenuItem label="Insert row below" onClick={() => editor.chain().focus().addRowAfter().run()} />
      <DropdownMenuItem label="Insert column left" onClick={() => editor.chain().focus().addColumnBefore().run()} />
      <DropdownMenuItem label="Insert column right" onClick={() => editor.chain().focus().addColumnAfter().run()} />
      <DropdownMenuDivider />
      <DropdownMenuItem label="Delete row" isDisabled={editor.isActive("tableHeader")}
        onClick={() => editor.chain().focus().deleteRow().run()} />
      <DropdownMenuItem label="Delete column" onClick={() => editor.chain().focus().deleteColumn().run()} />
      <DropdownMenuItem label="Delete table" onClick={() => editor.chain().focus().deleteTable().run()} />
    </DropdownMenu>
  );
}

export function PolicyToolbar({ editor }: { editor: Editor }) {
  const [link, setLink] = useState<string>();
  const [label, setLabel] = useState("");
  const inTable = editor.isActive("table");
  const inLink = editor.isActive("link");
  const needsLabel = !inLink && editor.state.selection.empty;
  const level = editor.getAttributes("heading").level;
  function openLink() {
    setLabel("");
    setLink(editor.getAttributes("link").href ?? "");
  }
  function closeLink() {
    setLink(undefined);
    editor.commands.focus();
  }
  function applyLink() {
    if (!link || !safeLink(link)) return;
    if (needsLabel) {
      editor.chain().focus().insertContent({ type: "text", text: label.trim() || link,
        marks: [{ type: "link", attrs: { href: link } }] }).run();
    } else {
      editor.chain().focus().extendMarkRange("link").setLink({ href: link }).run();
    }
    closeLink();
  }
  const marks = (
    <>
      <Tool label="Bold" icon={Bold} active={editor.isActive("bold")} action={() => editor.chain().focus().toggleBold().run()} />
      <Tool label="Italic" icon={Italic} active={editor.isActive("italic")} action={() => editor.chain().focus().toggleItalic().run()} />
      <Tool label="Inline code" icon={Code} active={editor.isActive("code")} action={() => editor.chain().focus().toggleCode().run()} />
      <Tool label="Link" icon={Link2} active={inLink} action={openLink} />
    </>
  );
  return (
    <>
      <div className="pe-tools" role="group" aria-label="Text formatting">
        {inTable ? <TableTools editor={editor} /> : (
          <DropdownMenu button={{ label: level ? `Heading ${level}` : "Text", size: "sm", variant: "ghost" }}>
            <DropdownMenuItem label="Text" onClick={() => editor.chain().focus().setParagraph().run()} />
            {([1, 2, 3, 4, 5, 6] as const).map(n => (
              <DropdownMenuItem key={n} label={`Heading ${n}`} onClick={() => editor.chain().focus().setHeading({ level: n }).run()} />
            ))}
          </DropdownMenu>
        )}
        <span />
        {marks}
        <span />
        <Tool label="Bullet list" icon={List} active={editor.isActive("bulletList")} disabled={inTable}
          action={() => editor.chain().focus().toggleBulletList().run()} />
        <Tool label="Numbered list" icon={ListOrdered} active={editor.isActive("orderedList")} disabled={inTable}
          action={() => editor.chain().focus().toggleOrderedList().run()} />
        <Tool label="Insert table" icon={Table2} active={inTable} disabled={inTable}
          action={() => editor.chain().focus().insertTable({ rows: 3, cols: 3, withHeaderRow: true }).run()} />
        <Tool label="Mention member" icon={AtSign} action={() => {
          const { $from } = editor.state.selection;
          editor.chain().focus().insertContent($from.parentOffset && !/\s$/.test($from.nodeBefore?.text ?? "") ? " @" : "@").run();
        }} />
        <span className="pe-spacer" />
        <Tool label="Undo" icon={Undo2} disabled={!editor.can().undo()} action={() => editor.chain().focus().undo().run()} />
        <Tool label="Redo" icon={Redo2} disabled={!editor.can().redo()} action={() => editor.chain().focus().redo().run()} />
      </div>
      {link !== undefined ? (
        <div className="pe-tools pe-context" onKeyDown={event => {
          if (event.key === "Escape" || event.key === "Enter") {
            event.stopPropagation();
            event.preventDefault();
            if (event.key === "Escape") closeLink();
            else applyLink();
          }
        }}>
          {needsLabel && <TextInput label="Link text" isLabelHidden placeholder="Link text" value={label} onChange={setLabel} />}
          <TextInput label="Address" isLabelHidden placeholder="https://" value={link} onChange={setLink}
            status={link && !safeLink(link) ? { type: "error", message: "Use https://, http:// or mailto:" } : undefined} />
          <Tool label="Apply link" icon={Check} disabled={!safeLink(link)} action={applyLink} />
          {inLink && <Tool label="Remove link" icon={Link2Off} action={() => {
            editor.chain().focus().extendMarkRange("link").unsetLink().run();
            closeLink();
          }} />}
          <Tool label="Cancel link" icon={X} action={closeLink} />
        </div>
      ) : null}
      {link === undefined && <BubbleMenu editor={editor} className="pe-tools pe-bubble" options={bubbleOptions}>
        {marks}
      </BubbleMenu>}
    </>
  );
}
