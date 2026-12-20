import { Card } from "@astryxdesign/core/Card";
import { ClickableCard } from "@astryxdesign/core/ClickableCard";
import { Grid } from "@astryxdesign/core/Grid";
import { Icon } from "@astryxdesign/core/Icon";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { formatFigure } from "../format";
import { InlineFacts } from "./InlineFacts";
import "../ui.css";

/**
 * Reflowing count tiles (LAYOUT-SPEC §1 and §3, [responsive] "Reflowing stat row"):
 * `Grid columns={{ minWidth: 240, max: 4 }} gap={4}`. Every tile in one row is as tall as the tallest, so the figures
 * of a row sit on one line. Below 640 px stat tiles go two to a row (`ui.css`, `.oc-tile-grid`), as a phone dashboard
 * does, instead of one tall column of cards. It holds tiles only (`StatTile`, `WideTile`, `Tile`); two panels side by side are a `Grid`.
 */
export function TileGrid({
  maxColumns = 4,
  isBesidePanel = false,
  "aria-label": ariaLabel,
  children,
}: {
  maxColumns?: 2 | 3 | 4;
  /**
   * For a row of tiles in the main column of a page with a Properties panel (about 740 px at 1440): the tile floor
   * drops to 200 px so three tiles share one row instead of leaving the third alone on a second row.
   */
  isBesidePanel?: boolean;
  "aria-label"?: string;
  children?: ReactNode;
}) {
  return (
    <Grid
      columns={{ minWidth: isBesidePanel ? 200 : 240, max: maxColumns }}
      gap={4}
      className="oc-tile-grid"
      role={ariaLabel ? "group" : undefined}
      aria-label={ariaLabel}
    >
      {children}
    </Grid>
  );
}

type TileLink =
  | {
    /** The whole tile opens this page (Astryx `ClickableCard`). */
    href: string;
    /** The link's accessible name: what the tile says, in words. */
    linkLabel: string;
  }
  | { href?: undefined; linkLabel?: undefined };

/**
 * Count tiles use the project card inset and can link to another page.
 * A record summary uses the row inset and separates its paragraphs by the same step.
 */
export function Tile(props: ((TileLink & { variant?: undefined }) | { variant: "record" }) & { children?: ReactNode }) {
  if (props.variant === "record") {
    return (
      <Card padding={3} className="oc-record-tile">
        <VStack gap={3}>{props.children}</VStack>
      </Card>
    );
  }
  const content = <VStack gap={1}>{props.children}</VStack>;
  if (props.href !== undefined) {
    return <ClickableCard href={props.href} label={props.linkLabel} padding={4}>{content}</ClickableCard>;
  }
  return <Card padding={4}>{content}</Card>;
}

type TileProgress = {
  label: string;
  value: number;
  max: number;
  /**
   * The bar's label names it for screen readers only. Kept for callers; a tile's bar is always named by the tile's
   * own label on screen.
   */
  isLabelHidden?: boolean;
};

type StatFigure =
  | {
    /**
     * The tile's one figure: a count (`3`), a readiness percentage (`77%`) or a one-word state (`Approved`). Pass
     * plain text: the tile draws it large. Passed as a secondary `Text`, it is a state with nothing to count
     * (`Nothing recorded`) and is drawn quietly at the large text step.
     */
    value: ReactNode;
    /** What the figure counts, after it in secondary ink on its baseline: `open`, `of 3 accepted`, `24 of 31 met`. */
    unit?: ReactNode;
    /** A bar of the same figure under it, for a count of a whole (`2 of 3`). */
    progress?: TileProgress;
  }
  | {
    value?: undefined;
    unit?: undefined;
    /**
     * The tile's one bar (Astryx `ProgressBar`), named by its label, with the facts under it. Prefer `value` with
     * `unit` and `progress` together: the count large, the bar as its picture.
     */
    progress: TileProgress;
  };

/**
 * A stat tile (DESIGN.md "Stat tiles"; shadcn's dashboard section card, Stripe's metric): a small label, one figure
 * drawn large with what it counts after it, at most one bar, and at most two facts on one muted line. Nothing else
 * goes in a tile. With `href` the whole tile is the link (a chevron at the label's end says so) and nothing inside it
 * is a second one. A figure belongs in a tile only when the reader acts on it, and the link opens the records it counts.
 */
export function StatTile(props: StatFigure & TileLink & {
  label: ReactNode;
  facts?: readonly [ReactNode] | readonly [ReactNode, ReactNode];
}) {
  const { label, value, unit, progress, facts, href, linkLabel } = props;
  const body = (
    <div className="oc-stat-tile-body">
      <div className="oc-stat-tile-head">
        <span className="oc-stat-tile-label">{label}</span>
        {href !== undefined && (
          <span className="oc-stat-tile-go" aria-hidden="true"><Icon icon="chevronRight" size="sm" color="inherit" /></span>
        )}
      </div>
      {value !== undefined && (
        <div className="oc-stat-tile-figure">
          <span className="oc-stat-tile-value">{formatFigure(value)}</span>
          {unit !== undefined && unit !== null && <>{" "}<span className="oc-stat-tile-unit">{unit}</span></>}
        </div>
      )}
      {progress && (
        <div className="oc-stat-tile-bar">
          <ProgressBar label={progress.label} value={progress.value} max={progress.max} isLabelHidden />
        </div>
      )}
      {facts && <InlineFacts items={facts} />}
    </div>
  );
  if (href !== undefined) {
    return <ClickableCard href={href} label={linkLabel} padding={5} className="oc-stat-tile">{body}</ClickableCard>;
  }
  return <Card padding={5} className="oc-stat-tile">{body}</Card>;
}

/**
 * A tile that takes a whole row of its `TileGrid`, for one fact that is not one of the row's figures (Home's next
 * audit under the framework tiles). Its label, value and facts read on one line, wrapping on a narrow screen, so it
 * never sits alone in a column beside empty cells.
 */
export function WideTile(props: TileLink & {
  label: ReactNode;
  value: ReactNode;
  facts?: readonly [ReactNode] | readonly [ReactNode, ReactNode];
}) {
  const { href, linkLabel } = props;
  const line = (
    <div className="oc-wide-tile-line">
      <span className="oc-stat-tile-label">{props.label}</span>
      <span className="oc-wide-tile-value">{formatFigure(props.value)}</span>
      {props.facts && <InlineFacts items={props.facts} />}
      {href !== undefined && (
        <span className="oc-stat-tile-go" aria-hidden="true"><Icon icon="chevronRight" size="sm" color="inherit" /></span>
      )}
    </div>
  );
  return (
    <div className="oc-wide-tile">
      {href !== undefined
        ? <ClickableCard href={href} label={linkLabel} padding={4} className="oc-stat-tile">{line}</ClickableCard>
        : <Card padding={4} className="oc-stat-tile">{line}</Card>}
    </div>
  );
}

/**
 * One share and the parts it is made of, across a whole row of its `TileGrid`: the label, the share drawn large with
 * its count, one bar the width of the tile, and under a hairline each part as its own small meter (name, count, bar).
 * The parts sit side by side from 40rem and one under another on a phone, so three bars of one measure are one card
 * instead of three tiles of unequal height.
 */
export function BreakdownTile({ label, value, unit, progress, parts }: {
  label: ReactNode;
  value: ReactNode;
  unit?: ReactNode;
  progress: TileProgress;
  parts: readonly { key: string; name: ReactNode; figure: ReactNode; progress: TileProgress }[];
}) {
  return (
    <div className="oc-wide-tile">
      <Card padding={5} className="oc-stat-tile">
        <div className="oc-stat-tile-body">
          <div className="oc-stat-tile-head"><span className="oc-stat-tile-label">{label}</span></div>
          <div className="oc-stat-tile-figure">
            <span className="oc-stat-tile-value">{formatFigure(value)}</span>
            {unit !== undefined && unit !== null && <>{" "}<span className="oc-stat-tile-unit">{unit}</span></>}
          </div>
          <div className="oc-stat-tile-bar">
            <ProgressBar label={progress.label} value={progress.value} max={progress.max} isLabelHidden />
          </div>
          {parts.length > 0 && (
            <div className="oc-breakdown-parts">
              {parts.map((part) => (
                <div key={part.key} className="oc-breakdown-part">
                  <div className="oc-breakdown-part-head">
                    <span className="oc-breakdown-part-name">{part.name}</span>
                    <span className="oc-breakdown-part-figure">{part.figure}</span>
                  </div>
                  <ProgressBar label={part.progress.label} value={part.progress.value} max={part.progress.max} isLabelHidden />
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}

/**
 * One bar with at most two facts on one muted line under it ("0% · 0 of 33"): the figure of a stat tile, and the same
 * figure wherever a list row or a peek shows that number, so a readiness bar reads alike on every screen. With
 * `isLabelHidden` the bar's label names it for screen readers only, for a row that stays two lines high.
 */
export function ProgressFigure({ label, value, max, facts, isLabelHidden = false }: {
  label: string;
  value: number;
  max: number;
  facts?: readonly [ReactNode] | readonly [ReactNode, ReactNode];
  isLabelHidden?: boolean;
}) {
  return (
    <VStack gap={1}>
      <ProgressBar label={label} value={value} max={max} isLabelHidden={isLabelHidden} />
      {facts && <InlineFacts items={facts} />}
    </VStack>
  );
}

/**
 * Hard boundary around a one-time secret (DESIGN pattern 12, LAYOUT-SPEC Q2).
 */
export function SecretCard({ children }: { children?: ReactNode }) {
  return (
    <Card padding={4}>
      <VStack gap={3}>{children}</VStack>
    </Card>
  );
}
