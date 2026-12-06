import type { ReactNode } from "react";
import "./ui.css";

/**
 * A list row with one trailing action. From 40rem the action keeps one line at the row's end, flush with the row's
 * padding, and the summary wraps in the room left; below 40rem the action follows the summary on its own line.
 */
export function RowWithAction({ summary, action }: { summary: ReactNode; action?: ReactNode }) {
  return (
    <div className="oc-row-with-action">
      <div className="oc-row-summary">{summary}</div>
      {action ? <div className="oc-row-action">{action}</div> : null}
    </div>
  );
}
