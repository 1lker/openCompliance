import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../../i18n/policiesRisksChecks";
import { DropdownMenu, DropdownMenuDivider, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { Editor } from "@tiptap/react";
import { BubbleMenu } from "@tiptap/react/menus";
import { AtSign, Bold, Check, Code, Italic, Link2, Link2Off, List, ListOrdered,
  Redo2, Table2, Undo2, X, type LucideIcon } from "lucide-react";
import { useState } from "react";
import { safeLink } from "./policyMarkdown";

const bubbleOptions = { placement: "top", offset: 8 } as const;

/** Whether the marks of the floating menu have text to act on, which a selected picture has not. */
function hasSelectedText({ editor, element, view, state, from, to }: {
  editor: Editor; element: HTMLElement; view: Editor["view"]; state: Editor["state"]; from: number; to: number;
}) {
  return editor.isEditable && (view.hasFocus() || element.contains(document.activeElement))
    && state.doc.textBetween(from, to).length > 0;
}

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
  const { t } = useTranslation("policies-risks-checks");
  return (
    <DropdownMenu button={{ label: t("policies.editorTable"), variant: "ghost", size: "sm" }}>
      <DropdownMenuItem label={t("policies.editorRowAbove")} isDisabled={editor.isActive("tableHeader")}
        onClick={() => editor.chain().focus().addRowBefore().run()} />
      <DropdownMenuItem label={t("policies.editorRowBelow")} onClick={() => editor.chain().focus().addRowAfter().run()} />
      <DropdownMenuItem label={t("policies.editorColumnLeft")} onClick={() => editor.chain().focus().addColumnBefore().run()} />
      <DropdownMenuItem label={t("policies.editorColumnRight")} onClick={() => editor.chain().focus().addColumnAfter().run()} />
      <DropdownMenuDivider />
      <DropdownMenuItem label={t("policies.editorDeleteRow")} isDisabled={editor.isActive("tableHeader")}
        onClick={() => editor.chain().focus().deleteRow().run()} />
      <DropdownMenuItem label={t("policies.editorDeleteColumn")} onClick={() => editor.chain().focus().deleteColumn().run()} />
      <DropdownMenuItem label={t("policies.editorDeleteTable")} onClick={() => editor.chain().focus().deleteTable().run()} />
    </DropdownMenu>
  );
}

export function PolicyToolbar({ editor }: { editor: Editor }) {
  const { t } = useTranslation("policies-risks-checks");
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
      <Tool label={t("policies.editorBold")} icon={Bold} active={editor.isActive("bold")} action={() => editor.chain().focus().toggleBold().run()} />
      <Tool label={t("policies.editorItalic")} icon={Italic} active={editor.isActive("italic")} action={() => editor.chain().focus().toggleItalic().run()} />
      <Tool label={t("policies.editorInlineCode")} icon={Code} active={editor.isActive("code")} action={() => editor.chain().focus().toggleCode().run()} />
      <Tool label={t("policies.editorLink")} icon={Link2} active={inLink} action={openLink} />
    </>
  );
  return (
    <>
      <div className="pe-bar">
      <div className="pe-tools" role="group" aria-label={t("policies.editorTextFormatting")}>
        {inTable ? <TableTools editor={editor} /> : (
          <DropdownMenu button={{ label: level ? t("policies.editorHeading", { level: formatInlineCount(level) }) : t("policies.editorText"), size: "sm", variant: "ghost" }}>
            <DropdownMenuItem label={t("policies.editorText")} onClick={() => editor.chain().focus().setParagraph().run()} />
            {([1, 2, 3, 4, 5, 6] as const).map(n => (
              <DropdownMenuItem key={n} label={t("policies.editorHeading", { level: formatInlineCount(n) })} onClick={() => editor.chain().focus().setHeading({ level: n }).run()} />
            ))}
          </DropdownMenu>
        )}
        <span />
        {marks}
        <span />
        <Tool label={t("policies.editorBulletList")} icon={List} active={editor.isActive("bulletList")} disabled={inTable}
          action={() => editor.chain().focus().toggleBulletList().run()} />
        <Tool label={t("policies.editorNumberedList")} icon={ListOrdered} active={editor.isActive("orderedList")} disabled={inTable}
          action={() => editor.chain().focus().toggleOrderedList().run()} />
        <Tool label={t("policies.editorInsertTable")} icon={Table2} active={inTable} disabled={inTable}
          action={() => editor.chain().focus().insertTable({ rows: 3, cols: 3, withHeaderRow: true }).run()} />
        <Tool label={t("policies.editorMention")} icon={AtSign} action={() => {
          const { $from } = editor.state.selection;
          editor.chain().focus().insertContent($from.parentOffset && !/\s$/.test($from.nodeBefore?.text ?? "") ? " @" : "@").run();
        }} />
        <span className="pe-spacer" />
        <Tool label={t("policies.editorUndo")} icon={Undo2} disabled={!editor.can().undo()} action={() => editor.chain().focus().undo().run()} />
        <Tool label={t("policies.editorRedo")} icon={Redo2} disabled={!editor.can().redo()} action={() => editor.chain().focus().redo().run()} />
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
          {needsLabel && <TextInput label={t("policies.editorLinkText")} isLabelHidden placeholder={t("policies.editorLinkText")} value={label} onChange={setLabel} />}
          <TextInput label={t("policies.editorAddress")} isLabelHidden placeholder={t("policies.editorAddressExample")} value={link} onChange={setLink}
            status={link && !safeLink(link) ? { type: "error", message: t("policies.editorLinkScheme") } : undefined} />
          <Tool label={t("policies.editorApplyLink")} icon={Check} disabled={!safeLink(link)} action={applyLink} />
          {inLink && <Tool label={t("policies.editorRemoveLink")} icon={Link2Off} action={() => {
            editor.chain().focus().extendMarkRange("link").unsetLink().run();
            closeLink();
          }} />}
          <Tool label={t("policies.editorCancelLink")} icon={X} action={closeLink} />
        </div>
      ) : null}
      </div>
      {link === undefined && <BubbleMenu editor={editor} className="pe-tools pe-bubble" options={bubbleOptions}
        shouldShow={hasSelectedText}>
        {marks}
      </BubbleMenu>}
    </>
  );
}
