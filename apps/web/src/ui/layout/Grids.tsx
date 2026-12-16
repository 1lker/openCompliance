import { Card } from "@astryxdesign/core/Card";
import { ClickableCard } from "@astryxdesign/core/ClickableCard";
import { Grid } from "@astryxdesign/core/Grid";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { InlineFacts } from "./InlineFacts";
import "../ui.css";

/**
 * Reflowing count tiles (LAYOUT-SPEC §1 and §3, [responsive] "Reflowing stat row"):
 * `Grid columns={{ minWidth: 240, max: 4 }} gap={3}`.
 */
export function TileGrid({
  maxColumns = 4,
  "aria-label": ariaLabel,
  children,
}: {
  maxColumns?: 2 | 3 | 4;
  "aria-label"?: string;
  children?: ReactNode;
}) {
  return (
    <Grid columns={{ minWidth: 240, max: maxColumns }} gap={3} role={ariaLabel ? "group" : undefined} aria-label={ariaLabel}>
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
 * One KPI / count tile inside `TileGrid` — one of the three allowed `Card` uses (LAYOUT-SPEC Q2). Card padding
 * `padding={4}` (claude.ai's project card measures 16 px). With `href` the whole tile is the link.
 */
export function Tile(props: TileLink & { children?: ReactNode }) {
  const content = <VStack gap={1}>{props.children}</VStack>;
  if (props.href !== undefined) {
    return <ClickableCard href={props.href} label={props.linkLabel} padding={4}>{content}</ClickableCard>;
  }
  return <Card padding={4}>{content}</Card>;
}

type StatFigure =
  | {
    /** The tile's one number, with the total it is part of ("1 of 3 checks"). */
    value: ReactNode;
    progress?: undefined;
  }
  | {
    value?: undefined;
    /**
     * The tile's one bar (Astryx `ProgressBar`), named by its label. With `isLabelHidden` the tile's own label names
     * it on screen and the bar's label names it for screen readers only.
     */
    progress: { label: string; value: number; max: number; isLabelHidden?: boolean };
  };

/**
 * A stat tile (layouts.md §4, "Coverage / readiness"): a small label (a status badge, or a mark with a name), one
 * number or one bar, and at most two facts on one muted line. Nothing else goes in a tile; with `href` the whole tile
 * is the link and nothing inside it is a second one.
 */
export function StatTile(props: StatFigure & TileLink & {
  label: ReactNode;
  facts?: readonly [ReactNode] | readonly [ReactNode, ReactNode];
}) {
  const link: TileLink = props.href !== undefined ? { href: props.href, linkLabel: props.linkLabel } : {};
  return (
    <Tile {...link}>
      {props.label}
      {props.progress
        ? <ProgressFigure {...props.progress} facts={props.facts} />
        : props.value}
      {!props.progress && props.facts && <InlineFacts items={props.facts} />}
    </Tile>
  );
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
  /** What the tile shows under its line across its whole width, such as the phases of an audit. */
  children?: ReactNode;
}) {
  const link: TileLink = props.href !== undefined ? { href: props.href, linkLabel: props.linkLabel } : {};
  return (
    <div className="oc-wide-tile">
      <Tile {...link}>
        <div className="oc-wide-tile-line">
          {props.label}
          {props.value}
          {props.facts && <InlineFacts items={props.facts} />}
        </div>
        {props.children}
      </Tile>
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
