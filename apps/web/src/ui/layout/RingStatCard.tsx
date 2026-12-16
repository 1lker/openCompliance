import { Card } from "@astryxdesign/core/Card";
import { ClickableCard } from "@astryxdesign/core/ClickableCard";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import "../ui.css";
import "./ring-stat-card.css";

const R = 42;
const C = 2 * Math.PI * R;

/**
 * One fraction as a ring: the arc in the accent ink on a quiet track, the count in the middle with its total under it. The ring
 * is the only percentage drawn; the words always carry the count.
 */
export function ProgressRing({ value, max, centre, caption, label }: {
  value: number;
  max: number;
  centre: ReactNode;
  caption?: ReactNode;
  /** The ring's name for a screen reader ("Checks passing: 1 of 3"). */
  label: string;
}) {
  const ratio = max > 0 ? Math.min(1, value / max) : 0;
  const dash = ratio * C;
  return (
    <span className="oc-progress-ring" role="img" aria-label={label}>
      <svg viewBox="0 0 100 100" aria-hidden="true">
        <circle cx={50} cy={50} r={R} className="oc-progress-ring-track" />
        {ratio > 0 && (
          <circle cx={50} cy={50} r={R} className="oc-progress-ring-arc" strokeDasharray={`${dash} ${C - dash}`} />
        )}
      </svg>
      <span className="oc-progress-ring-centre">
        <span className="oc-progress-ring-value">{centre}</span>
        {caption && <Text type="supporting" color="secondary">{caption}</Text>}
      </span>
    </span>
  );
}

type CardLink = { href: string; linkLabel: string } | { href?: undefined; linkLabel?: undefined };

/**
 * A count tile that shows one fraction as a ring, with a few lines of context beside it (`1 failed`,
 * `1 insufficient evidence`). It sits in `TileGrid` like `StatTile` and shares its anatomy (label, padding, the
 * chevron of a link); with `href` the whole card is the link. Kept for the screens that have one: a new tile is a
 * `StatTile` with a bar, which reads the same fraction in less room and lines up with the tiles beside it.
 */
export function RingStatCard({ label, ring, context, href, linkLabel }: CardLink & {
  label: ReactNode;
  ring: { value: number; max: number; centre: ReactNode; caption?: ReactNode; label: string };
  context?: ReactNode;
}) {
  const body = (
    <div className="oc-stat-tile-body">
      <div className="oc-stat-tile-head">
        <span className="oc-stat-tile-label">{label}</span>
        {href !== undefined && (
          <span className="oc-stat-tile-go" aria-hidden="true"><Icon icon="chevronRight" size="sm" color="inherit" /></span>
        )}
      </div>
      <div className="oc-ring-stat-card-body">
        <ProgressRing {...ring} />
        {context && <div className="oc-ring-stat-card-context">{context}</div>}
      </div>
    </div>
  );
  if (href !== undefined) {
    return <ClickableCard href={href} label={linkLabel} padding={5} className="oc-stat-tile">{body}</ClickableCard>;
  }
  return <Card padding={5} className="oc-stat-tile">{body}</Card>;
}
