import { useRef, type ReactNode } from "react";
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
  const factRef = useRef<HTMLSpanElement>(null);
  const heading = <span className="oc-test-heading" title={titleText}>{title}</span>;
  const finding = fact && (
    <>
      <span className="oc-test-fact" ref={factRef}>{fact}</span>
      <Tooltip anchorRef={factRef} content={detail ?? fact} touchTrigger="tap" />
    </>
  );
  if (result === undefined) {
    return (
      <div className="oc-test-line">
        {heading}
        {finding}
        {more && <span>{more}</span>}
      </div>
    );
  }
  return (
    <div className="oc-test-stacked">
      {heading}
      <div className="oc-test-line">
        {result}
        {finding}
        {more && <span>{more}</span>}
        <span className="oc-test-time">{checked}</span>
      </div>
    </div>
  );
}
