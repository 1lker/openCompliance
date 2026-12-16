import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Icon } from "@astryxdesign/core/Icon";
import "../icons";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { ProgressRing } from "./RingStatCard";
import "./readiness-card.css";

/** One count beside the ring, with the dot of its state ("40 not met"). */
export type ReadinessCount = { label: string; count: number; tone: "success" | "warning" | "error" | "neutral" };

/**
 * A part of the framework, shown under the figure: a pill that links to the part when it is on (with its own figure
 * and the figure's words for a screen reader), or a quiet add button when it is not.
 */
export type ReadinessPart =
  | { key: string; label: string; href: string; figure?: string; accessibleLabel?: string }
  | { key: string; label: string; onAdd: () => void; addLabel: string; isDisabled?: boolean };

export function PartAction({ part }: { part: ReadinessPart }) {
  if ("onAdd" in part) {
    return (
      <Button variant="ghost" size="sm" label={part.label} icon={<Icon icon="oc:add" />} aria-label={part.addLabel}
        isDisabled={part.isDisabled} onClick={part.onAdd} />
    );
  }
  return (
    <a className="oc-readiness-pill" href={part.href} aria-label={part.accessibleLabel}>
      <Text>{part.label}</Text>
      {part.figure && <Text type="supporting" color="secondary" hasTabularNumbers>{part.figure}</Text>}
    </a>
  );
}

export type ReadinessCardProps = {
  /** The framework's name in words: the accessible name of the card's group. */
  label: string;
  mark: ReactNode;
  /** The framework's name, a link to its page. One line, cut with an ellipsis. */
  name: ReactNode;
  /** One muted line under the name: edition, scope. */
  meta?: ReactNode;
  /** The `⋯` menu at the end of the title row. */
  menu?: ReactNode;
  /** The ring: met out of applicable, the percentage in the middle and the count under it. */
  ring?: { value: number; max: number; centre: ReactNode; caption: ReactNode; label: string };
  /** In place of the ring when no requirement applies yet. */
  empty?: ReactNode;
  counts: readonly ReadinessCount[];
  /** One more muted fact under the counts ("43 of 43 have a control"). */
  note?: ReactNode;
  /** The label over the parts ("Trust Services Categories"), and the parts. */
  parts?: { label: string; items: readonly ReadinessPart[] };
  /** The card's one next step, an `ActionLink`, at the end of its last row. */
  action?: ReactNode;
};

/**
 * An active framework on the Frameworks page: the title row (mark, name over its edition, `⋯`), then the readiness ring
 * beside the counts it is made of, then the framework's parts where it has them, and the one next step. No status
 * badge: the card stands in the Active region, which says it.
 */
export function ReadinessCard({ label, mark, name, meta, menu, ring, empty, counts, note, parts, action }: ReadinessCardProps) {
  return (
    <Card padding={5} height="100%">
      <div className="oc-readiness-card" role="group" aria-label={label}>
        <div className="oc-readiness-card-head">
          <span className="oc-readiness-card-mark">{mark}</span>
          <div className="oc-readiness-card-title">
            <Text weight="medium" maxLines={1}>{name}</Text>
            {meta && <Text type="supporting" color="secondary" maxLines={1}>{meta}</Text>}
          </div>
          {menu}
        </div>
        <div className="oc-readiness-card-body">
          {ring ? <ProgressRing {...ring} /> : empty}
          <ul className="oc-readiness-card-counts">
            {counts.map((count) => (
              <li key={count.label}>
                <span className="oc-readiness-dot" data-tone={count.tone} aria-hidden />
                <Text hasTabularNumbers weight="medium">{count.count}</Text>
                <Text color="secondary">{count.label}</Text>
              </li>
            ))}
            {note && <li className="oc-readiness-card-note"><Text type="supporting" color="secondary">{note}</Text></li>}
          </ul>
        </div>
        {parts && (
          <div className="oc-readiness-card-parts">
            <Text type="supporting" color="secondary">{parts.label}</Text>
            <ul aria-label={parts.label}>
              {parts.items.map((part) => <li key={part.key}><PartAction part={part} /></li>)}
            </ul>
          </div>
        )}
        {action && <div className="oc-readiness-card-foot">{action}</div>}
      </div>
    </Card>
  );
}
