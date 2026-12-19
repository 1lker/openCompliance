import { FormLayout } from "@astryxdesign/core/FormLayout";
import type { ReactNode } from "react";
import { RowWithAction } from "../RowWithAction";

/** Keep the empty message and the picker together, including in a narrow drawer. */
export function DocumentSelection({ empty, summary, action }: {
  empty: boolean;
  summary: ReactNode;
  action: ReactNode;
}) {
  const row = <RowWithAction summary={summary} action={action} />;
  return empty ? <div className="oc-empty-document">{row}</div> : row;
}

/** Use the form measure even when the record column has more space. */
export function QuestionGroup({ children }: { children: ReactNode }) {
  return <FormLayout className="oc-question-group">{children}</FormLayout>;
}

/** A single checkbox group in reading order, reflowing with the available form width. */
export function ChoiceGrid({ children, singleColumn }: { children: ReactNode; singleColumn?: boolean }) {
  return <div className="oc-choice-grid" data-single-column={singleColumn || undefined}>{children}</div>;
}

/** A selector that switches the current view, rather than editing an answer. */
export function CurrentSelector({ children }: { children: ReactNode }) {
  return <div className="oc-current-selector">{children}</div>;
}
