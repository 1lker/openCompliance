import { useTranslation } from "react-i18next";
import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import type { Editor } from "@tiptap/react";
import type { WorkspaceAccess } from "../../api";
import { listAssignmentMembers, type AssignmentMember } from "../../assignment-members/transport";
import { sameMemberScope } from "../../shared/access";
import { withRequestTimeout } from "../../shared/timeouts";
import { Person } from "../Person";

export function mentionAtCursor(editor: Editor) {
  const { empty, $from } = editor.state.selection;
  if (!empty || editor.isActive("codeBlock") || editor.isActive("code") || editor.isActive("link")) return;
  const before = $from.parent.textBetween(0, $from.parentOffset, "", "\n");
  return /(?:^|\s)@([^\s@]{0,63})$/.exec(before)?.[1];
}

/** Space between the line of the "@" and the list, in px. */
const LIST_GAP = 4;

/** Where the visible part of the form ends: the box that scrolls it stops above the form's own buttons. */
function visibleBottom(paper: Element) {
  for (let box = paper.parentElement; box; box = box.parentElement) {
    if (/auto|scroll/.test(getComputedStyle(box).overflowY)) return Math.min(box.getBoundingClientRect().bottom, window.innerHeight);
  }
  return window.innerHeight;
}

/** Puts the list under the "@" it completes, or over it where the visible editor ends too soon below. */
function placeAtMention(list: HTMLElement, editor: Editor, query: string) {
  const paper = list.offsetParent;
  if (!paper) return;
  const at = editor.view.coordsAtPos(Math.max(0, editor.state.selection.from - query.length - 1));
  const frame = paper.getBoundingClientRect();
  const isBelow = at.bottom + LIST_GAP + list.offsetHeight <= visibleBottom(paper);
  const top = isBelow ? at.bottom + LIST_GAP : at.top - LIST_GAP - list.offsetHeight;
  const left = Math.min(at.left - frame.left, paper.clientWidth - list.offsetWidth - LIST_GAP);
  list.style.top = `${top - frame.top - paper.clientTop}px`;
  list.style.left = `${Math.max(LIST_GAP, left)}px`;
}

export function PolicyMentions({ editor, access, query }: { editor: Editor; access: WorkspaceAccess; query: string }) {
  const { t } = useTranslation("policies-risks-checks");
  const id = useId();
  const [people, setPeople] = useState<AssignmentMember[]>();
  const [failed, setFailed] = useState(false);
  const [index, setIndex] = useState(0);
  const [dismissed, setDismissed] = useState(false);
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const controller = new AbortController();
    const timer = setTimeout(async () => {
      try {
        const pages = await Promise.all((["operator", "reviewer", "tester", "participant"] as const).map(role =>
          listAssignmentMembers({ workspaceId: access.workspaceId, memberId: access.memberId, role, prefix: query },
            withRequestTimeout(controller.signal))));
        if (controller.signal.aborted) return;
        if (pages.some(page => !sameMemberScope(page.access, access))) throw new Error("Workspace changed");
        const members = new Map<string, AssignmentMember>();
        for (const page of pages) {
          for (const person of page.members ?? []) {
            if (person.displayName && page.memberIds.includes(person.memberId)) members.set(person.memberId, person);
          }
        }
        setPeople([...members.values()].slice(0, 6));
      } catch {
        if (!controller.signal.aborted) setFailed(true);
      }
    }, 150);
    return () => { clearTimeout(timer); controller.abort(); };
  }, [access, query]);

  function choose(person: AssignmentMember) {
    const to = editor.state.selection.from;
    if (mentionAtCursor(editor) !== query) return;
    editor.chain().focus().insertContentAt({ from: to - query.length - 1, to }, [
      { type: "text", text: "@" + person.displayName, marks: [{ type: "bold" }] },
      { type: "text", text: " ", marks: [] },
    ]).unsetBold().run();
  }

  useEffect(() => {
    if (dismissed) return;
    const field = editor.view.dom;
    function keydown(e: KeyboardEvent) {
      if (e.isComposing) return;
      if (e.key === "Escape") setDismissed(true);
      else if (!people?.length) return;
      else if (e.key === "Enter") choose(people[index]!);
      else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        setIndex((index + (e.key === "ArrowDown" ? 1 : -1) + people.length) % people.length);
      } else return;
      e.preventDefault();
      e.stopPropagation();
    }
    field.addEventListener("keydown", keydown, true);
    field.setAttribute("aria-controls", id);
    if (people?.length) field.setAttribute("aria-activedescendant", id + index);
    return () => {
      field.removeEventListener("keydown", keydown, true);
      field.removeAttribute("aria-controls");
      field.removeAttribute("aria-activedescendant");
    };
  });

  // The text's own scroll box moves the "@" under a list that stands outside it, and a resize wraps its line anew.
  useLayoutEffect(() => {
    const place = () => { if (list.current) placeAtMention(list.current, editor, query); };
    place();
    document.addEventListener("scroll", place, true);
    window.addEventListener("resize", place);
    return () => {
      document.removeEventListener("scroll", place, true);
      window.removeEventListener("resize", place);
    };
  });

  if (dismissed) return null;
  return (
    <div ref={list} className="pe-members" id={id} role="listbox" aria-label={t("policies.editorMembers")}>
      {people?.length ? people.map((person, i) => (
        <button type="button" key={person.memberId} role="option" aria-selected={i === index} id={id + i}
          onMouseDown={e => e.preventDefault()} onClick={() => choose(person)}>
          <Person person={{ id: person.memberId, displayName: person.displayName, active: true }} inline
            secondary={person.contactEmail} />
        </button>
      )) : <span role="status">{failed ? t("policies.editorMembersFailed") : people ? t("policies.editorNoMembers") : t("policies.editorFindingMembers")}</span>}
    </div>
  );
}
