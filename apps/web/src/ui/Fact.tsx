import type { ReactNode } from "react";
import "./ui.css";

/**
 * One fact of a supporting line (`Text className="oc-facts-line"`). Facts that share a line are joined by "·"; the mark
 * never begins or ends a line.
 */
export function Fact({ children }: { children: ReactNode }) {
  return (
    <span className="oc-fact">
      <span className="oc-fact-mark" aria-hidden="true">·</span>
      {children}
    </span>
  );
}
