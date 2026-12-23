import type { ReactNode } from "react";
import { keepWholeUnitsInNode, useInWideRegister } from "../wholeUnits";
import "../ui.css";

/** Keep the identity, recorded finding and context on separate lines, in reading order. */
export function CompactRow({ title, detail, actions, meta, footer, finding }: {
  title: ReactNode;
  detail?: ReactNode;
  actions?: ReactNode;
  meta?: ReactNode;
  footer?: ReactNode;
  finding?: string;
}) {
  const wide = useInWideRegister();
  const fact = finding && <span className="oc-compact-fact">{wide ? keepWholeUnitsInNode(finding) : finding}</span>;
  return (
    <div className="oc-compact-row" data-oc-row-title="">
      <div className="oc-compact-line">
        {wide ? keepWholeUnitsInNode(title) : title}
        {actions}
      </div>
      {meta && <div className="oc-compact-line oc-compact-meta">{meta}</div>}
      {fact}
      {wide ? keepWholeUnitsInNode(detail) : detail}
      {footer && <div className="oc-compact-line oc-compact-footer">{footer}</div>}
    </div>
  );
}
