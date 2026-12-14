import { Card } from "@astryxdesign/core/Card";
import { ClickableCard } from "@astryxdesign/core/ClickableCard";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { ProgressRing } from "../charts/Donut";
import { Sparkline } from "../charts/Sparkline";
import "../charts.css";

/**
 * A change against an earlier reading: an arrow, the signed difference and the period it is measured over
 * (`↗ +1 vs 7 days ago`). It is a number, not a state, so it is plain text; only the arrow takes a tone, and only when
 * the direction is good or bad for this figure (`goodWhen`): more failed checks is bad, more passing is good.
 */
export type StatDelta = {
  change: number;
  /** What the period is measured against ("vs 7 days ago"). */
  period: string;
  /** Unit after the number ("stage", "stages"); none for a bare count. */
  unit?: string;
  goodWhen: "up" | "down";
};

export function DeltaText({ change, period, unit, goodWhen }: StatDelta) {
  const direction = change > 0 ? "up" : change < 0 ? "down" : "flat";
  const tone = direction === "flat" ? "secondary" : direction === goodWhen ? "success" : "error";
  const icon = direction === "up" ? "oc:trendUp" : direction === "down" ? "oc:trendDown" : "oc:trendFlat";
  const signed = change > 0 ? `+${change}` : change < 0 ? `−${Math.abs(change)}` : "No change";
  return (
    <span className="oc-delta" data-direction={direction}>
      <Icon icon={icon} size="sm" color={tone} />
      <Text type="supporting" weight="semibold" hasTabularNumbers>{change === 0 ? signed : `${signed}${unit ? ` ${unit}` : ""}`}</Text>
      <Text type="supporting" color="secondary">{period}</Text>
    </span>
  );
}

type CardLink = { href: string; linkLabel: string } | { href?: undefined; linkLabel?: undefined };

type StatCardFigure =
  | {
    variant?: "default";
    /** The card's one number ("1"), with `unit` beside it ("of 3 checks"). */
    value: ReactNode;
    unit?: ReactNode;
    /** Earlier readings, oldest first, ending with today's; drawn as a sparkline. */
    trend?: readonly number[];
    trendLabel?: string;
    /** The top of the sparkline's scale (the total), so cards side by side compare; the data's maximum otherwise. */
    trendMax?: number;
    ring?: undefined;
  }
  | {
    variant: "ring";
    value?: undefined;
    unit?: undefined;
    trend?: undefined;
    trendLabel?: undefined;
    trendMax?: undefined;
    /** One fraction drawn as a ring, its count in the middle. */
    ring: { value: number; max: number; centre: ReactNode; caption?: ReactNode; label: string };
  };

/**
 * A stat card (reference: an overview's KPI tiles): a small label, one number with its unit, the change since an earlier
 * reading and, when there is history, a sparkline; or, as `variant="ring"`, one fraction as a ring with a line of context
 * beside it. It sits in `TileGrid` like `StatTile`, and with `href` the whole card is the link.
 */
export function StatCard(props: StatCardFigure & CardLink & {
  label: ReactNode;
  delta?: StatDelta;
  /** One line under the figure (`1 failed · 1 insufficient evidence`). */
  context?: ReactNode;
}) {
  const body = (
    <div className="oc-stat-card" data-variant={props.variant ?? "default"}>
      <div className="oc-stat-card-head">
        {props.label}
      </div>
      {props.variant === "ring" ? (
        <div className="oc-stat-card-ring">
          <ProgressRing {...props.ring} />
          <div className="oc-stat-card-context">
            {props.context}
            {props.delta && <DeltaText {...props.delta} />}
          </div>
        </div>
      ) : (
        <div className="oc-stat-card-figure">
          <div className="oc-stat-card-number">
            <div className="oc-stat-card-value">
              <Text type="large" weight="semibold" hasTabularNumbers>{props.value}</Text>
              {props.unit && <Text type="supporting" color="secondary" hasTabularNumbers>{props.unit}</Text>}
            </div>
            {props.delta && <DeltaText {...props.delta} />}
          </div>
          {props.trend && <Sparkline values={props.trend} label={props.trendLabel ?? "Trend"} max={props.trendMax} />}
        </div>
      )}
      {props.variant !== "ring" && props.context}
    </div>
  );
  if (props.href !== undefined) {
    return <ClickableCard href={props.href} label={props.linkLabel} padding={4}>{body}</ClickableCard>;
  }
  return <Card padding={4}>{body}</Card>;
}

/**
 * The highlighted card that leads an overview (reference: the "Total revenue" hero): the same parts as a stat card,
 * a larger number, a soft accent wash behind it, room for a chart and an `actions` slot (a period `SegmentedControl`).
 * It spans two columns of `TileGrid` from 40rem. It is never a whole-card link, because it holds a control.
 */
export function HeroStatCard({ label, value, unit, delta, actions, children }: {
  label: ReactNode;
  value: ReactNode;
  unit?: ReactNode;
  delta?: StatDelta;
  actions?: ReactNode;
  /** The chart under the figure (`AreaTrend`). */
  children?: ReactNode;
}) {
  return (
    <Card padding={4} className="oc-stat-card-hero">
      <div className="oc-stat-card" data-variant="hero">
        <div className="oc-stat-card-head">
          {label}
          {actions && <div className="oc-stat-card-actions">{actions}</div>}
        </div>
        <div className="oc-stat-card-number">
          <div className="oc-stat-card-value">
            <Text type="display-3" weight="semibold" hasTabularNumbers>{value}</Text>
            {unit && <Text color="secondary" hasTabularNumbers>{unit}</Text>}
          </div>
          {delta && <DeltaText {...delta} />}
        </div>
        {children}
      </div>
    </Card>
  );
}
