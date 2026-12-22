import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { ChevronUp } from "lucide-react";
import { useId, type ReactNode } from "react";
import { SegmentedBar, type BarSegment } from "../SegmentedBar";
import "./register-overview.css";

export type OverviewFigure = {
  key: string;
  label: string;
  /** What the bar does not count, said in words at the end of its name's line. */
  note?: string;
  total: number;
  segments: readonly BarSegment[];
};

/**
 * What a register adds up to, above its rows: one or two split bars on the soft surface, and one button that unfolds the
 * detail behind them (the risk matrix) under the figures. The detail is folded until it is asked for, so the first
 * record stays near the top of the page.
 */
export function RegisterOverview({ label, figures, detailLabel, isOpen, onOpenChange, children }: {
  label: string;
  figures: readonly OverviewFigure[];
  /** The button's words, which name the detail and not the act: `Risk matrix`. */
  detailLabel: string;
  isOpen: boolean;
  onOpenChange: (isOpen: boolean) => void;
  children: ReactNode;
}) {
  const detailId = useId();
  return (
    <section className="oc-register-overview" aria-label={label}>
      <div className="oc-register-overview-head">
        <div className="oc-register-overview-figures">
          {figures.map((figure) => (
            <div key={figure.key} role="group" aria-label={figure.label} className="oc-register-overview-figure">
              <div className="oc-register-overview-name">
                <span>{figure.label}</span>
                {figure.note && <span className="oc-register-overview-note">{figure.note}</span>}
              </div>
              <SegmentedBar total={figure.total} segments={figure.segments} tone="muted" />
            </div>
          ))}
        </div>
        <Button
          label={detailLabel}
          variant="ghost"
          aria-expanded={isOpen}
          aria-controls={isOpen ? detailId : undefined}
          icon={<Icon icon={isOpen ? ChevronUp : "chevronDown"} size="sm" />}
          onClick={() => onOpenChange(!isOpen)}
        />
      </div>
      {isOpen && <div id={detailId} className="oc-register-overview-detail">{children}</div>}
    </section>
  );
}
