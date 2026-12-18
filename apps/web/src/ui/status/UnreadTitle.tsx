import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import type { ReactNode } from "react";
import "../ui.css";

/**
 * A notification's title in a list (Linear's inbox): an unread one leads with a small accent dot and reads in the
 * strong weight; a screen reader hears the word (`label`, "New") before it. A read one is the plain title.
 */
export function UnreadTitle({ title, isUnread, label }: { title: ReactNode; isUnread: boolean; label: string }) {
  if (!isUnread) return <>{title}</>;
  return (
    <span className="oc-unread-title">
      <span className="oc-unread-dot" aria-hidden />
      <VisuallyHidden>{`${label}: `}</VisuallyHidden>
      <strong>{title}</strong>
    </span>
  );
}
