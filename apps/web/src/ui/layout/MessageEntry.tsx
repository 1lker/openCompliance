import type { ReactNode } from "react";
import { PersonAvatar } from "../PersonAvatar";
import "./message-entry.css";

/**
 * One message of a conversation (DESIGN.md, Histories and texts): its writer's initials at the left, the name and time
 * on one line, and the text under the name at reading size. Replies go in `replies`, inside the message they answer.
 */
export function MessageEntry({ writer, head, end, children, replies }: {
  /** The writer's name, for the initials; left out for a deleted message. */
  writer?: string;
  /** Who wrote it and when, without an avatar of its own. */
  head?: ReactNode;
  /** The message's own actions at the end of the first line. */
  end?: ReactNode;
  /** The text, its files and what can be done with it. */
  children: ReactNode;
  replies?: ReactNode;
}) {
  return (
    <div className="oc-message">
      <PersonAvatar name={writer} />
      <div className="oc-message-body">
        {(head || end) && (
          <div className="oc-message-head">
            {head}
            {end && <span className="oc-message-end">{end}</span>}
          </div>
        )}
        {children}
        {replies}
      </div>
    </div>
  );
}
