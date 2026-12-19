import type { ReactNode } from "react";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import "../ui.css";

/** Keep the title and finding on one line, or move the finding between the result and time on phones. */
export function CompactTestCell({ title, titleText, fact, detail, more, result, checked }: {
  title: ReactNode;
  titleText: string;
  fact?: string;
  detail?: string;
  more?: ReactNode;
  result?: ReactNode;
  checked?: ReactNode;
}) {
  const heading = <div className="oc-test-heading" title={titleText}>{title}</div>;
  const finding = fact && (
    <Tooltip content={detail ?? fact} touchTrigger="tap">
      <span className="oc-test-fact" title={detail ?? fact}>{fact}</span>
    </Tooltip>
  );
  if (result === undefined) {
    return (
      <div className="oc-test-line">
        {heading}
        {finding}
        {more}
      </div>
    );
  }
  return (
    <div className="oc-test-stacked">
      {heading}
      <div className="oc-test-line">
        {result}
        {finding}
        {more}
        <div className="oc-test-time">{checked}</div>
      </div>
    </div>
  );
}
