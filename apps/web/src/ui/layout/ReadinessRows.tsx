import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import type { ReactNode } from "react";
import { SegmentedBar, type BarSegment } from "../SegmentedBar";
import "../icons";
import "./readiness-rows.css";

/** A part of the framework left out of its scope, offered as a quiet add button under its rows. */
export type ReadinessPart = { key: string; label: string; onAdd: () => void; addLabel: string; isDisabled?: boolean };

function AddPart({ part }: { part: ReadinessPart }) {
  return (
    <Button variant="ghost" size="sm" label={part.label} icon={<Icon icon="oc:add" />} aria-label={part.addLabel}
      isDisabled={part.isDisabled} onClick={part.onAdd} />
  );
}

// Framework, bar, requirements met, current evidence, next action and menu.
const COLUMN_COUNT = 6;

export type ReadinessRow = {
  key: string;
  /** The framework's name in words: the accessible name of its group. */
  label: string;
  mark?: ReactNode;
  name: ReactNode;
  meta?: ReactNode;
  /** The parts of `total` the bar draws: met, due soon, not met. */
  total: number;
  segments: readonly BarSegment[];
  /** The count at the end of the bar ("3 of 43"), or words when nothing applies. */
  figure: ReactNode;
  /** The figure in words, read in its place by a screen reader (`19%, 9 of 47 requirements met`). */
  figureLabel?: string;
  evidence?: string;
  action?: ReactNode;
  menu?: ReactNode;
  /** Rows of the framework's parts, shown below it. */
  children?: readonly ReadinessRow[];
  /** The parts that can still be added, as quiet add buttons under the parts. */
  addable?: readonly ReadinessPart[];
};

function Row({ row, nested }: { row: ReadinessRow; nested?: boolean }) {
  const { t } = useTranslation("controls-frameworks");
  return (
    <div className="oc-readiness-row" role="row" data-nested={nested || undefined}>
      <div className="oc-readiness-row-name" role="rowheader">
        {row.mark && <span className="oc-readiness-row-mark">{row.mark}</span>}
        <div className="oc-readiness-row-title">
          <Text weight={nested ? undefined : "medium"}>{row.name}</Text>
          {row.meta && <Text type="supporting" color="secondary">{row.meta}</Text>}
        </div>
      </div>
      {!nested && <span aria-hidden className="oc-readiness-mobile-caption">{t("requirementsMet")}</span>}
      <div className="oc-readiness-row-bar" role="cell">
        <SegmentedBar total={Math.max(row.total, 1)} segments={row.segments} tone="muted" hasLegend={false} />
      </div>
      <div className="oc-readiness-row-figure" role="cell">
        {row.figureLabel ? (
          <>
            <span aria-hidden>{row.figure}</span>
            <VisuallyHidden>{row.figureLabel}</VisuallyHidden>
          </>
        ) : row.figure}
      </div>
      <div className="oc-readiness-row-evidence" role="cell">
        {row.evidence && (
          <>
            <span className="oc-readiness-unit"><Text color="secondary">{t("controlsWithCurrentEvidence")}</Text></span>
            <Text hasTabularNumbers>{row.evidence}</Text>
          </>
        )}
      </div>
      <div className="oc-readiness-row-action" role="cell">{row.action}</div>
      <div className="oc-readiness-row-menu" role="cell">{row.menu}</div>
    </div>
  );
}

/** One table for active frameworks, with category counts kept on their respective rows. */
export function ReadinessRows({ rows, label }: { rows: readonly ReadinessRow[]; label: string }) {
  const { t } = useTranslation("controls-frameworks");
  return (
    <div className="oc-readiness-rows" role="table" aria-label={label}>
      <div className="oc-readiness-table" role="presentation">
        <div className="oc-readiness-head" role="row">
          <div role="columnheader">{t("framework")}</div>
          <div className="oc-readiness-caption" role="columnheader" aria-colspan={2}>{t("requirementsMet")}</div>
          <div role="columnheader">{t("controlsWithCurrentEvidence")}</div>
          <div className="oc-readiness-row-action" role="columnheader"><VisuallyHidden>{t("actions")}</VisuallyHidden></div>
          <div role="columnheader" />
        </div>
        {rows.map((row) => (
          <div key={row.key} className="oc-readiness-group" role="rowgroup" aria-label={row.label}>
            <Row row={row} />
            {row.children?.map((child) => <Row key={child.key} row={child} nested />)}
            {row.addable && row.addable.length > 0 && (
              <div className="oc-readiness-add" role="row">
                <div role="cell" aria-colspan={COLUMN_COUNT}>
                  {row.addable.map((part) => <AddPart key={part.key} part={part} />)}
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

type FrameworkFact = { label: string; value: ReactNode };

export function FrameworkSummary({ label, items, attribution }: {
  label: string;
  items: readonly FrameworkFact[];
  attribution: ReactNode;
}) {
  return (
    <div className="oc-framework-summary">
      <dl aria-label={label}>
        {items.map((item) => (
          <div key={item.label}>
            <dt><Text color="secondary">{item.label}</Text></dt>
            <dd>{item.value}</dd>
          </div>
        ))}
      </dl>
      {attribution}
    </div>
  );
}

export function RequirementSummary({ children }: { children: ReactNode }) {
  return <p className="oc-requirement-summary" dir="auto">{children}</p>;
}

/** The bar and unmet action belong to requirements alone. The other counts open their own gap lists. */
export function ReadinessFacts({ label, requirement, items }: {
  label: string;
  requirement: FrameworkFact & { detail: ReactNode };
  items: readonly FrameworkFact[];
}) {
  return (
    <div className="oc-framework-progress">
      <dl className="oc-readiness-facts" aria-label={label}>
        <div className="oc-readiness-result">
          <dt>{requirement.label}</dt>
          <dd className="oc-readiness-total">{requirement.value}</dd>
          <dd className="oc-readiness-requirement-detail">{requirement.detail}</dd>
        </div>
        {items.map((item) => (
          <div className="oc-readiness-part" key={item.label}>
            <dt>{item.label}</dt>
            <dd>{item.value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function MappedControlFacts({ owner, freshness, children }: {
  owner: ReactNode;
  freshness: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="oc-mapped-control-facts">
      <div>{owner}{freshness}</div>
      {children}
    </div>
  );
}
