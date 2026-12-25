import { useTranslation } from "react-i18next";
import { Card } from "@astryxdesign/core/Card";
import { Divider } from "@astryxdesign/core/Divider";
import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton, type SkeletonRadius } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useContext, type ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import { LeadFactsContext } from "../layout/Facts";
import { TileGrid } from "../layout/Grids";
import { ListRow, Rows } from "../layout/Rows";
import { HomeBoard } from "../layout/HomeCards";
import { Page, type PageType } from "../layout/Page";
import { useIsInsidePage, useShellPageContext } from "../layout/PageContext";
import { usePageHostContext } from "../layout/PageHostContext";
import { PageSlot } from "../layout/PageSlot";
import { TopBarTrail, useIsTrailInTopBar } from "../layout/TopBarTrail";
import { WayfindingBreadcrumbs } from "../layout/WayfindingBreadcrumbs";
import "../layout/outcome-panel.css";
import "../ui.css";

/**
 * Loading placeholders (DESIGN.md 4.5, "Skeletons and loading states"). A page loads as its own shape: the same page
 * frame and column, the header where the header will be, the tab row and the filter row at their heights, rows at the
 * real row height, the Properties panel and the cards in the grids the page uses. Text loads as `Line`, a bar the
 * height of the text's x-height in the line box the text will take, so nothing moves when the words arrive.
 */

function Bar({
  width = "100%",
  height = 4,
  radius = 1,
}: {
  width?: string;
  height?: number;
  radius?: SkeletonRadius;
}) {
  return (
    <Skeleton
      width={width}
      height={`var(--spacing-${height})`}
      radius={radius}
    />
  );
}

/**
 * The text step a `Line` stands for: body text (14 / 20), the meta line under a row title (13 / 17), a page title
 * (28 / 34, 24 / 30 below 640 px), a tile's figure (32) or Home's large figure (44). `states.css` sizes the line box
 * and the bar in it.
 */
type LineSize = "body" | "meta" | "title" | "figure" | "display";

/**
 * One line of text while it loads: the text's own line box holding a bar about 60% of it (12 px in the 20 px body
 * line), as shadcn and Vercel draw text placeholders. The list keeps the height its text will have, and the bar reads
 * as a line of words rather than as a field. `isNarrowOnly` draws a line only below 640 px, where the text wraps.
 */
function Line({ width = "100%", size = "body", isNarrowOnly = false }: { width?: string; size?: LineSize; isNarrowOnly?: boolean }) {
  return (
    <span className="oc-skeleton-line" data-size={size === "body" ? undefined : size} data-narrow-only={isNarrowOnly ? "true" : undefined}>
      <Skeleton width={width} height="var(--oc-skeleton-bar)" radius={1} />
    </span>
  );
}

/** A control's outline (a button, a search field, a tab pill) at the control's own height. */
function Control({ width, height = "var(--size-element-sm)", isPill = false }: { width: string; height?: string; isPill?: boolean }) {
  return <Skeleton width={width} height={height} radius={isPill ? "rounded" : 2} />;
}

/** Reserve one line for a register’s facets, or the Filters button on a phone. */
export function FacetSkeleton() {
  const narrow = useIsNarrow();
  return (
    <span className="oc-skeleton-pulse" aria-hidden="true">
      <Control
        width={FILTER_CHIP_WIDTHS[0]}
        height={narrow ? "var(--spacing-11)" : "calc(var(--size-element-md) + 2 * var(--border-width))"}
        isPill
      />
    </span>
  );
}

/** Widths of the two lines of a placeholder row, alternating so a column of rows reads as text, not as a grid. */
const ROW_LINE_WIDTHS = [
  ["min(82%, 15rem)", "min(58%, 10rem)"],
  ["min(68%, 12.5rem)", "min(50%, 8.5rem)"],
  ["min(76%, 18rem)", "min(64%, 12rem)"],
] as const;

function rowWidths(index: number): readonly [string, string] {
  return ROW_LINE_WIDTHS[index % ROW_LINE_WIDTHS.length] ?? ROW_LINE_WIDTHS[0];
}

/** A register row is 63 px wide (two lines) and 104 px below 640 px (the status takes its own line). */
const ROW_HEIGHT = { wide: 63, narrow: 104 } as const;
const MAX_FILL_ROWS = 24;

/** As many rows as fill the window, so a long list does not load as five rows and then run down the screen. */
function useFillRows(rows: number | undefined): number {
  const narrow = useIsNarrow();
  if (rows !== undefined) return rows;
  const viewport = typeof window === "undefined" ? 1000 : window.innerHeight;
  return Math.min(MAX_FILL_ROWS, Math.ceil(viewport / (narrow ? ROW_HEIGHT.narrow : ROW_HEIGHT.wide)));
}

/**
 * One register or list row as `RegisterTable` and `ListRow` draw it: the title on the 20 px line with the status chip
 * at its end, the meta line (13 / 17) under it, `--spacing-3` above and below, a hairline between rows that takes no
 * height. Below 640 px the chip takes its own line and the meta line wraps, as the stacked row does.
 */
function SkeletonRow({ index, hasStatus = true }: { index: number; hasStatus?: boolean }) {
  const [title, meta] = rowWidths(index);
  return (
    <div className="oc-skeleton-row">
      <Line width={title} />
      {hasStatus && <span className="oc-skeleton-row-status"><Control width="5.5rem" height="var(--spacing-5)" isPill /></span>}
      <Line size="meta" width={meta} />
      <Line size="meta" width="min(40%, 6.5rem)" isNarrowOnly />
    </div>
  );
}

function SkeletonRows({ count, hasStatus = true }: { count: number; hasStatus?: boolean }) {
  return (
    <div className="oc-skeleton-rows">
      {Array.from({ length: count }, (_, index) => <SkeletonRow key={index} index={index} hasStatus={hasStatus} />)}
    </div>
  );
}

type HeaderToolbar = "tabs-filters" | "tabs" | "filters";
/** A header toolbar, a search inside the list, tabs over a count, or no toolbar. */
export type RegisterToolbarSkeleton = HeaderToolbar | "none" | "body-search" | "tabs-count";

/**
 * The register's filter row (DESIGN.md §4.9) as the loaded page stands it: the view tabs (the current one a filled
 * pill) with the search, filter chips and sort on one line over the tab row's hairline, in the selection toolbar's
 * slot (`tabs-filters`); the tabs alone on their hairline (`tabs`); or the filters alone (`filters`). The rows then
 * start where the loaded table starts. Below 640 px the tabs keep their line and the search takes the line under them.
 */
function RegisterToolbarSkeleton({ variant, filters, hasSearch }: { variant: HeaderToolbar; filters: number; hasSearch: boolean }) {
  const hasTabs = variant !== "filters";
  const hasFilters = variant !== "tabs";
  return (
    <div className="oc-skeleton-toolbar" data-variant={variant} aria-hidden="true">
      <div className="oc-skeleton-pulse oc-skeleton-toolbar-row">
        {hasTabs && (
          <span className="oc-skeleton-toolbar-tabs">
            <Control width="4.5rem" height="var(--oc-skeleton-pill)" isPill />
            <span className="oc-skeleton-tab"><Line width="3.5rem" /></span>
          </span>
        )}
        {hasFilters && (
          <span className="oc-skeleton-toolbar-filters">
            {hasSearch && <span className="oc-skeleton-toolbar-search"><Control width="100%" height="var(--oc-skeleton-control)" /></span>}
            {Array.from({ length: filters }, (_, index) => (
              <span key={index} className="oc-skeleton-toolbar-chip"><Control width={FILTER_CHIP_WIDTHS[index % FILTER_CHIP_WIDTHS.length] ?? "6rem"} height="var(--oc-skeleton-control)" /></span>
            ))}
            <span className="oc-skeleton-toolbar-sort"><Control width="6.5rem" height="var(--oc-skeleton-control)" /></span>
          </span>
        )}
      </div>
    </div>
  );
}

const FILTER_CHIP_WIDTHS = ["6.5rem", "5.5rem", "6rem", "5rem", "6.5rem"] as const;

/**
 * The header of a record whose title is not known yet: the wayfinding line (the screen's own trail when it knows it),
 * the title bar on the title's own line (one line from 640 px, two below, where a record's name wraps) and the
 * actions (`⋯` and the primary) level with it.
 */
function RecordHeaderSkeleton({ breadcrumbs, isTitleShort = false }: { breadcrumbs?: ReactNode; isTitleShort?: boolean }) {
  const host = usePageHostContext();
  const isTrailInTopBar = useIsTrailInTopBar();
  return (
    <div className="oc-page-header oc-skeleton-header">
      {breadcrumbs !== undefined ? (
        <TopBarTrail><WayfindingBreadcrumbs areaBreadcrumbs={host?.areaBreadcrumbs} screenBreadcrumbs={breadcrumbs} /></TopBarTrail>
      ) : isTrailInTopBar ? null : (
        <span className="oc-skeleton-crumbs oc-skeleton-pulse" aria-hidden="true"><Line size="meta" width="8.5rem" /></span>
      )}
      <div className="oc-skeleton-title-row oc-skeleton-pulse" aria-hidden="true">
        <span className="oc-skeleton-title">
          <Line size="title" width="min(72%, 26rem)" />
          {!isTitleShort && <Line size="title" width="55%" isNarrowOnly />}
        </span>
        <span className="oc-skeleton-header-actions">
          <Control width="var(--size-element-sm)" />
          <Control width="7.5rem" />
        </span>
      </div>
    </div>
  );
}

/** A record's tab row: the current tab a filled pill, the others their labels, on the tab row's hairline (`Page tabs`). */
function RecordTabsSkeleton() {
  return (
    <div className="oc-skeleton-tabs oc-skeleton-pulse" aria-hidden="true">
      <Control width="5.25rem" height="var(--spacing-8)" isPill />
      {["3.25rem", "4.25rem", "3rem", "3.75rem"].map((width, index) => (
        <span key={index} className="oc-skeleton-tab"><Line width={width} /></span>
      ))}
    </div>
  );
}

/** Count on a separate line below tabs, aligned with the loaded count-only FilterBar. */
export function CountToolbarSkeleton() {
  return (
    <div className="oc-skeleton-count-toolbar oc-skeleton-pulse" aria-hidden="true">
      <Bar width="8.5rem" height={3} />
    </div>
  );
}

/** The Properties panel's facts: label beside value, one per row on the panel's hairlines (`record-page.css`). */
/** A loading page knows no fact yet: its pills are placeholders. */
const NO_LABELS: readonly string[] = [];
/** The widths of the pills a record's facts are under its title on a phone (`FactPills`). */
const FACT_PILL_WIDTHS = ["6rem", "5rem", "10rem"] as const;

function PropertiesSkeleton({ rows = 4 }: { rows?: number }) {
  if (useContext(LeadFactsContext)) {
    return (
      <HStack className="oc-skeleton-pulse" aria-hidden="true" gap={2} wrap="wrap">
        {FACT_PILL_WIDTHS.map((width) => <Control key={width} width={width} height="var(--spacing-8)" isPill />)}
      </HStack>
    );
  }
  const values = ["min(70%, 7rem)", "min(85%, 9rem)", "min(60%, 6rem)", "min(75%, 8rem)", "min(55%, 5.5rem)"];
  return (
    <div className="oc-facts oc-skeleton-pulse" aria-hidden="true">
      <dl>
        {Array.from({ length: rows }, (_, index) => (
          <SkeletonFact key={index} label={index % 2 === 0 ? "70%" : "85%"} value={values[index % values.length] ?? "70%"} />
        ))}
      </dl>
    </div>
  );
}

function SkeletonFact({ label, value }: { label: string; value: string }) {
  return (
    <>
      <dt><Line width={label} /></dt>
      <dd><Line width={value} /></dd>
    </>
  );
}

/**
 * A section as a detail page draws it (`record-page.css`): the muted band with the title's line, then rows.
 * On a page that draws regions without frames it is the region's title line over its rows.
 */
function RegionCardSkeleton({ rows, titleWidth = "9rem" }: { rows: number; titleWidth?: string }) {
  return (
    <VStack as="section" gap={3} className="oc-region oc-skeleton-region" aria-hidden="true">
      <div className="oc-region-header">
        <div className="oc-region-title-row"><Line width={titleWidth} /></div>
      </div>
      <SkeletonRows count={rows} />
    </VStack>
  );
}

/** Companion skeleton for a record that opens with its `OutcomePanel`: the panel's sentence and bar, then the first rows. */
function OutcomeSkeletonBody() {
  return (
    <VStack gap={10}>
      <div className="oc-outcome-panel" aria-hidden="true">
        <VStack gap={5}>
          <Line width="min(80%, 34rem)" />
          <Line width="min(60%, 26rem)" />
          <Bar width="100%" height={3} />
        </VStack>
      </div>
      <RegionCardSkeleton rows={5} />
    </VStack>
  );
}

/**
 * Companion skeleton for a record page's content column: the first section with its rows and the start of the
 * next (DESIGN.md 4.9, Record page). The frame around it (header, tabs, Properties panel) is `PageSkeleton kind="record"`.
 */
export function RecordSkeletonBody() {
  return (
    <VStack gap={4}>
      <RegionCardSkeleton rows={5} />
      <RegionCardSkeleton rows={2} titleWidth="7rem" />
    </VStack>
  );
}

/**
 * One count tile as `TileGrid` holds it (`StatTile`): the label, then the figure (or the progress bar of a tile that
 * counts towards a whole), then the fact under it.
 */
function StatTileSkeleton({ index, hasBar }: { index: number; hasBar: boolean }) {
  return (
    <Card padding={5} className="oc-stat-tile">
      <div className="oc-stat-tile-body">
        <Line width={index % 2 === 0 ? "min(70%, 9rem)" : "min(55%, 7rem)"} />
        {hasBar ? <ProgressSkeleton /> : <Line size="figure" width="var(--spacing-12)" />}
        <Line size="meta" width={index % 2 === 0 ? "min(60%, 7.5rem)" : "min(45%, 6rem)"} />
      </div>
    </Card>
  );
}

/** A progress bar (`ProgressBar`, 8 px) in the 12 px row a stat tile gives it. */
function ProgressSkeleton() {
  return <span className="oc-skeleton-progress"><Skeleton width="100%" height="var(--spacing-2)" radius="rounded" /></span>;
}

/** A region's title row on a page whose regions are not framed: the 20 px title line, and an action at its end. */
function RegionHeadSkeleton({ width = "7rem", hasAction = false }: { width?: string; hasAction?: boolean }) {
  return (
    <div className="oc-skeleton-region-head">
      <Line width={width} />
      {hasAction && <Control width="8rem" />}
    </div>
  );
}

/**
 * Companion skeleton for an overview page: its count tiles in the page's own `TileGrid` (three or four to a row from
 * 640 px, two below), then the list region under them. Overview pages draw their regions without frames.
 */
function OverviewSkeletonBody({ tiles }: { tiles: number }) {
  return (
    <TileGrid>
      {Array.from({ length: tiles }, (_, index) => <StatTileSkeleton key={index} index={index} hasBar={index < 3} />)}
    </TileGrid>
  );
}

/** One catalogue card (`CatalogueCard`): the mark beside the name and its facts, the action at the end, a line under. */
function CatalogueCardSkeleton({ index }: { index: number }) {
  const [name, meta] = rowWidths(index);
  return (
    <Card padding={4}>
      <VStack gap={3}>
        <div className="oc-skeleton-catalogue-head">
          <Control width="var(--spacing-6)" height="var(--spacing-6)" />
          <span className="oc-skeleton-catalogue-text">
            <Line width={name} />
            <Line size="meta" width={meta} />
          </span>
          <Control width="var(--spacing-12)" />
        </div>
        <Line width="min(70%, 14rem)" />
      </VStack>
    </Card>
  );
}

/**
 * Companion skeleton for a catalogue overview (Frameworks): the active ones as rows in one framed list, then the
 * catalogue as cards two to a row.
 */
function CatalogueSkeletonBody() {
  return (
    <VStack gap={4}>
      <VStack gap={3}>
        <RegionHeadSkeleton width="4.5rem" hasAction />
        <div className="oc-skeleton-framed-list" data-rows-kind="readiness"><SkeletonRows count={3} /></div>
      </VStack>
      <VStack gap={3}>
        <RegionHeadSkeleton width="5rem" />
        <Line size="meta" width="5.5rem" />
        <TileGrid maxColumns={2}>
          {Array.from({ length: 6 }, (_, index) => <CatalogueCardSkeleton key={index} index={index} />)}
        </TileGrid>
      </VStack>
    </VStack>
  );
}

/** A Home card's title bar (`HomeCard`): the title's line, and the quiet action at its end when the card has one. */
function HomeCardHead({ width, hasAction = false }: { width: string; hasAction?: boolean }) {
  return (
    <div className="oc-home-card-head">
      <Line width={width} />
      {hasAction && <Control width="5.5rem" height="var(--size-element-md)" />}
    </div>
  );
}

/** Home's frameworks card: a meter per framework (name and figure, bar, count). */
function HomeMetersCardSkeleton() {
  return (
    <section className="oc-home-card">
      <HomeCardHead width="6rem" hasAction />
      <div className="oc-home-card-body">
        <span className="oc-skeleton-meters">
          {[0, 1, 2].map((index) => (
            <span key={index} className="oc-skeleton-stack" data-gap="meter">
              <Line width={rowWidths(index)[1]} />
              <Skeleton width="100%" height="var(--spacing-2)" radius="rounded" />
              <Line size="meta" width={rowWidths(index)[0]} />
            </span>
          ))}
        </span>
      </div>
    </section>
  );
}

/** Reserve the checklist meter, phase bands and steps in the same rail slot as the loaded card. */
type SetupPhases = readonly string[];

export function HomeSetupSkeleton({ phases }: { phases: SetupPhases }) {
  const { t } = useTranslation("shell-home");
  const narrow = useIsNarrow();
  const actionHeight = narrow ? "var(--spacing-11)" : "var(--size-element-md)";
  return (
    <section className="oc-home-card" aria-busy="true" aria-label={t("setup.loadingTheSetupChecklist")}>
      <HomeCardHead width="7.5rem" />
      <div className="oc-home-card-body">
        <Skeleton width="100%" height="var(--spacing-2)" radius="rounded" />
        {phases.map((key, phase) => (
          <VStack key={key} gap={1}>
            <Control width="100%" height="var(--oc-setup-band-height)" />
            <Rows kind="steps">
              <ListRow
                leading={<Skeleton width="var(--spacing-4)" height="var(--spacing-4)" radius="rounded" />}
                title={<Line width={rowWidths(phase)[0]} />}
                meta={<Line size="meta" width={rowWidths(phase)[1]} />}
              />
            </Rows>
          </VStack>
        ))}
      </div>
      <div className="oc-home-card-foot"><Control width="8rem" height={actionHeight} isPill /></div>
    </section>
  );
}

/**
 * Companion skeleton for Home (`Page type="dashboard"`), in its shape (`HomeBoard`): the opening sentence, the work as
 * tabs over a lead and rows, the program's columns under it. The audit beside the work appears once it is known.
 */
function DashboardSkeletonBody({ setupPhases }: { setupPhases?: SetupPhases }) {
  const { t } = useTranslation("shell-home");
  return (
    <HomeBoard
      programLabel={t("home.coverage")}
      headline={<Line size="display" width="min(80%, 28rem)" />}
      main={(
        <section className="oc-home-stack">
          <div className="oc-home-stack-head">
            <Line width="8rem" />
            <Control width="6.5rem" height="var(--size-element-md)" />
          </div>
          <Skeleton width="100%" height="7rem" radius={4} />
          <SkeletonRows count={4} />
        </section>
      )}
      program={(
        <>
          <HomeMetersCardSkeleton />
          <HomeMetersCardSkeleton />
        </>
      )}
      setup={setupPhases && <HomeSetupSkeleton phases={setupPhases} />}
    />
  );
}

/** The setup band and the first instruction blocks, before the workspace identity resolves. */
export function SetupSkeletonBody() {
  return (
    <VStack gap={5}>
      <Bar height={9} />
      <Line width="min(100%, 24rem)" />
      {[0, 1, 2].map((step) => (
        <HStack key={step} gap={3} vAlign="start">
          <Control width="var(--spacing-6)" height="var(--spacing-6)" isPill />
          <VStack gap={1} width="100%">
            <Line width="min(60%, 12rem)" />
            <Line />
            <Line width="80%" />
          </VStack>
        </HStack>
      ))}
    </VStack>
  );
}

/** Companion skeleton for a region that loads a connection's facts and rows inside another page (Home, Program scope, the GitHub regions). */
export function ConnectionSkeletonBody() {
  return (
    <VStack gap={6}>
      <HStack gap={6} wrap="wrap">
        {[0, 1, 2, 3].map((index) => (
          <VStack key={index} gap={0}>
            <Line size="meta" width="5rem" />
            <Line width="9rem" />
          </VStack>
        ))}
      </HStack>
      <VStack gap={3}>
        <Line width="min(80%, 10rem)" />
        <SkeletonRows count={4} />
      </VStack>
    </VStack>
  );
}

/**
 * Companion skeleton for a connector's own page as the record template draws it (DESIGN.md pattern 18): the facts
 * beside the content (through `PageSlot`, so they are the same inside a page that is already drawn and in the route's
 * pending frame), then the result panel over its tests, so little moves when the page settles. Only `PageSkeleton
 * kind="connection"` draws it; a region of another page uses `ConnectionSkeletonBody`, which claims no panel.
 */
function ConnectionPageSkeletonBody() {
  return (
    <>
      <PageSlot name="facts"><PropertiesSkeleton /></PageSlot>
      <OutcomeSkeletonBody />
    </>
  );
}

function SettingLines({ count, seed = 0 }: { count: number; seed?: number }) {
  return (
    <div className="oc-skeleton-framed-list" data-rows-kind="settings">
      {Array.from({ length: count }, (_, index) => (
        <div key={index} className="oc-skeleton-setting">
          <Line width={rowWidths(index + seed)[1]} />
          <Line width="min(30%, 7rem)" />
        </div>
      ))}
    </div>
  );
}

/**
 * Companion skeleton for one group of `SettingRows` that loads on a settings page already drawn. Leave `label` out
 * where the group beside it already says what is loading.
 */
export function SettingRowsSkeleton({ label, rows }: { label?: string; rows: number }) {
  if (!label) return <div aria-hidden="true" className="oc-skeleton-pulse"><SettingLines count={rows} /></div>;
  return <PendingBox label={label}><SettingLines count={rows} /></PendingBox>;
}

/**
 * Companion skeleton for a settings page: its groups as the framed rows `SettingsGroup` draws (a label on the start,
 * the value or action at the end, `--spacing-4` above and below).
 */
function SettingsSkeletonBody({ rows }: { rows: number }) {
  const firstGroup = Math.min(rows, 4);
  const groups = rows > firstGroup ? [firstGroup, rows - firstGroup] : [firstGroup];
  return (
    <VStack gap={8}>
      {groups.map((count, group) => (
        <VStack key={group} gap={3}>
          {group > 0 && <RegionHeadSkeleton width="8.5rem" />}
          <SettingLines count={count} seed={group} />
        </VStack>
      ))}
    </VStack>
  );
}

/**
 * Companion skeleton for a stepped settings form (Company profile): the four steps of its `Stepper` side by side,
 * then its first questions, each a label over its choices.
 */
function StepsSkeletonBody() {
  return (
    <VStack gap={8}>
      <div className="oc-skeleton-steps">
        {["4.5rem", "6rem", "4.5rem", "5.5rem"].map((width, index) => (
          <span key={index} className="oc-skeleton-step">
            <span className="oc-skeleton-step-bar"><Skeleton width="100%" height="var(--spacing-1)" radius="rounded" /></span>
            <span className="oc-skeleton-step-dot"><Skeleton width="var(--spacing-4)" height="var(--spacing-4)" radius="rounded" /></span>
            <Line width={`min(100%, ${width})`} />
          </span>
        ))}
      </div>
      <VStack gap={6}>
        {[5, 3].map((choices, question) => (
          <VStack key={question} gap={3}>
            <span className="oc-skeleton-stack">
              <Line width={question === 0 ? "min(80%, 17rem)" : "min(60%, 11rem)"} />
              {question === 0 && <Line size="meta" width="min(60%, 12rem)" />}
            </span>
            <VStack gap={2}>
              {Array.from({ length: choices }, (_, index) => (
                <span key={index} className="oc-skeleton-choice">
                  <Skeleton width="var(--spacing-6)" height="var(--spacing-6)" radius="rounded" />
                  <Line width={index % 2 === 0 ? "4.5rem" : "6.5rem"} />
                </span>
              ))}
            </VStack>
          </VStack>
        ))}
      </VStack>
    </VStack>
  );
}

/** Companion skeleton for a short form page (heading, 3 label/input pairs, action row). */
export function FormSkeletonBody() {
  return (
    <VStack gap={6}>
      <VStack gap={2}>
        <Line width="min(65%, 16rem)" />
        <Line width="min(90%, 26rem)" />
      </VStack>
      <VStack gap={4}>
        {["min(40%, 8rem)", "min(45%, 10rem)", "min(35%, 7rem)"].map((labelWidth, index) => (
          <VStack key={index} gap={2}>
            <Line width={labelWidth} />
            <Control width="100%" height="var(--size-element-lg)" />
          </VStack>
        ))}
      </VStack>
      <HStack gap={2} justify="end">
        <Control width="min(35%, 6rem)" height="var(--size-element-md)" />
        <Control width="min(45%, 8rem)" height="var(--size-element-md)" />
      </HStack>
    </VStack>
  );
}

/**
 * Companion skeleton inside a peek drawer (`InfoDrawer` / `PeekPanel`): the peek's facts as label and value pairs,
 * a hairline, then a section title and its lines, as the peek will draw them.
 */
export function PeekSkeleton({ label }: { label: string }) {
  return (
    <VStack gap={4} role="status" aria-busy="true" aria-label={label} className="oc-skeleton-pulse">
      <VStack gap={2}>
        {["min(60%, 9rem)", "min(70%, 11rem)", "min(50%, 7rem)", "min(64%, 10rem)"].map((width, index) => (
          <div key={index} className="oc-skeleton-pair">
            <Line width="min(80%, 5.5rem)" />
            <Line width={width} />
          </div>
        ))}
      </VStack>
      <Divider />
      <VStack gap={2}>
        <Line width="min(40%, 7rem)" />
        {[0, 1, 2].map((index) => (
          <VStack key={index} gap={0}>
            <Line width={rowWidths(index)[0]} />
            <Line size="meta" width={rowWidths(index)[1]} />
          </VStack>
        ))}
      </VStack>
    </VStack>
  );
}

/**
 * Inline skeleton for a region or section while its own query loads: `rows` items of a text line and a meta line
 * each, the first longer, on the region's content line. It never draws full-width slabs, which read as empty fields.
 */
export function RegionSkeleton({
  as = "div",
  label,
  rows = 3,
}: {
  as?: "div" | "ul" | "ol";
  label: string;
  rows?: number;
}) {
  const lines = (index: number) => (
    <VStack gap={0} aria-hidden="true">
      <Line width={rowWidths(index)[0]} />
      <Line width={rowWidths(index)[1]} />
    </VStack>
  );
  const items = Array.from({ length: rows }, (_, index) => (
    as === "div" ? <div key={index}>{lines(index)}</div> : <li key={index}>{lines(index)}</li>
  ));
  if (as === "ul" || as === "ol") {
    return (
      <>
        <VisuallyHidden role="status" aria-label={label}>{label}</VisuallyHidden>
        <VStack as={as} gap={3} aria-busy="true" aria-label={label} className="oc-divider-rows oc-skeleton-pulse">
          {items}
        </VStack>
      </>
    );
  }
  return (
    <VStack gap={3} aria-busy="true" aria-label={label} className="oc-skeleton-pulse">
      <VisuallyHidden role="status" aria-label={label}>{label}</VisuallyHidden>
      {items}
    </VStack>
  );
}

/**
 * Placeholder rows for a `DividerRows` list, or a table read as one, while it loads. The rows keep the list's own row
 * padding and dividers and give each line of text its line box (`Line`, `--spacing-5`; the two lines of an item sit `gap={1}`
 * apart, as in `ItemLines`), so the region is as tall as the rows that replace it. `header` adds one single-line row
 * for a table's column headings.
 */
export function DividerRowsSkeleton({
  as = "ul",
  kind = "records",
  label,
  rows,
  lines = 2,
  header = false,
}: {
  as?: "ul" | "ol";
  kind?: "records" | "log";
  label: string;
  rows: number;
  lines?: 1 | 2;
  header?: boolean;
}) {
  return (
    <>
      <VisuallyHidden role="status" aria-label={label}>{label}</VisuallyHidden>
      <VStack as={as} gap={0} aria-busy="true" aria-label={label} className="oc-divider-rows oc-skeleton-pulse" data-rows-kind={kind}>
        {header && (
          <li className="oc-divider-row">
            <VStack aria-hidden="true">
              <Line width="min(40%, 8.5rem)" />
            </VStack>
          </li>
        )}
        {Array.from({ length: rows }, (_, index) => (
          <li key={index} className="oc-divider-row">
            <VStack gap={1} aria-hidden="true">
              <Line width={rowWidths(index)[0]} />
              {lines === 2 && <Line width={rowWidths(index)[1]} />}
            </VStack>
          </li>
        ))}
      </VStack>
    </>
  );
}

/** Single-line inline row skeleton (e.g. a review's remediation item) matching a 28 px (`--spacing-7`) row height. */
export function InlineRowSkeleton({ label }: { label: string }) {
  return (
    <HStack gap={3} vAlign="center" justify="between" aria-busy="true">
      <VisuallyHidden role="status">{label}</VisuallyHidden>
      <HStack gap={4} vAlign="center" wrap="wrap" aria-hidden="true">
        <Line width="3.5rem" />
        <Line width="9.5rem" />
        <Line width="7rem" />
      </HStack>
      <HStack aria-hidden="true">
        <Bar width="var(--spacing-7)" height={7} radius={1} />
      </HStack>
    </HStack>
  );
}

/** Single-line inline text skeleton matching body line height (`--spacing-5`) for metadata values. */
export function InlineTextSkeleton({ label }: { label: string }) {
  return (
    <span role="status" aria-busy="true" aria-label={label} className="oc-skeleton-inline">
      <Line width="8.5rem" />
    </span>
  );
}

/** One row of the command menu while its record is read, or `isBlank`, which only keeps the row's place. */
export function CommandRowSkeleton({ label, isBlank }: { label: string; isBlank: boolean }) {
  return (
    <HStack gap={3} vAlign="center" className="oc-command-row" data-stand-in={isBlank ? "blank" : "loading"}>
      <VisuallyHidden>{label}</VisuallyHidden>
      <Skeleton width="var(--spacing-4)" height="var(--spacing-4)" radius={1} />
      <VStack gap={1} className="oc-command-stand-in">
        <Line />
        <Line isNarrowOnly />
      </VStack>
    </HStack>
  );
}

/** Decorative loading bar for an individual cell inside a table that already announces busy state. */
export function CellPendingSkeleton() {
  return (
    <span aria-hidden="true">
      <Bar width="var(--spacing-12)" height={3} radius="rounded" />
    </span>
  );
}

/** Small standalone loading bar (e.g. initial session verification). Omit `label` for decorative placeholders. */
export function EntryPendingSkeleton({ label }: { label?: string }) {
  if (!label || !label.trim()) {
    return <CellPendingSkeleton />;
  }
  return (
    <PendingBox label={label}>
      <Bar width="var(--spacing-12)" height={3} radius="rounded" />
    </PendingBox>
  );
}

export function PendingBox({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <VisuallyHidden role="status" aria-label={label}>{label}</VisuallyHidden>
      <div aria-busy="true">
        <div aria-hidden="true" className="oc-skeleton-pulse">{children}</div>
      </div>
    </div>
  );
}

/** One header action as a placeholder: an icon button (`⋯`), a secondary button or the primary. */
export type HeaderActionSkeleton = "icon" | "secondary" | "primary";

export type SettingsSkeletonLayout = "rows" | "steps";

export type PageSkeletonKind = "register" | "record" | "connection" | "overview" | "dashboard" | "settings" | "form";

/** Which overview: count tiles over a list (an ISMS, coverage), or a catalogue of cards (Frameworks). */
export type OverviewSkeletonLayout = "tiles" | "catalogue";

/**
 * Full-page companion skeleton (DESIGN.md 4.5, "Skeletons and loading states"). It has the shape of the page that
 * replaces it, so nothing moves when the data arrives:
 * - the same `Page` kind selects the column while loading and after the content arrives;
 * - `register`: the filter row (view tabs, search, filters, sort) on one line with its hairline, then rows at the
 *   register's row height, as many as fill the window (`rows` when the count is known);
 * - `record`: the header (wayfinding line, title bar, actions), the tab row, the summary line (`hasSummary`), the
 *   sections and the Properties panel beside them from the same container width as the record;
 * - `overview`: count tiles in `TileGrid` over a list, or the catalogue (`overview="catalogue"`);
 * - `dashboard`: Home's two columns (`HomeBoard`) with its cards.
 * Rendered inside a `Page` (a screen's own frame), it draws only its body.
 */
export function PageSkeleton({
  kind,
  setupPhases,
  label,
  rows,
  toolbar = "tabs-filters",
  filters = 3,
  hasSearch = true,
  hasSummary = false,
  overview = "tiles",
  settings = "rows",
  tiles = 6,
  hideHeader = false,
  awaitsAreaTabs = false,
  headerActions,
  hasProperties = true,
  hasOutcome = false,
  hasTabs = !hasOutcome,
  plainFacts = hasOutcome,
  recordBody = "regions",
  isTitleShort = false,
  breadcrumbs,
  overlays,
}: {
  kind: PageSkeletonKind;
  setupPhases?: SetupPhases;
  label: string;
  /** How many rows the list will show when that is known; otherwise the rows fill the window. */
  rows?: number;
  /** The register's filter row; a short list such as the inbox has none. */
  toolbar?: RegisterToolbarSkeleton;
  /** How many filter chips follow the search in that row. */
  filters?: number;
  /** Whether that filter row starts with a search field. */
  hasSearch?: boolean;
  /** Whether the record opens with its summary line (a processing purpose, a privacy request's description). */
  hasSummary?: boolean;
  overview?: OverviewSkeletonLayout;
  /** A settings page's content: framed setting rows, or a stepped form (Company profile). */
  settings?: SettingsSkeletonLayout;
  /** How many count tiles an `overview` shows. */
  tiles?: number;
  hideHeader?: boolean;
  /** Whether a settings page will stand under area tabs, so it takes their frame before the area shell mounts. */
  awaitsAreaTabs?: boolean;
  /**
   * The header actions the screen itself adds once it has loaded (`New policy`, `⋯`), in their order, as placeholders
   * level with the title. Only where the shell draws no action for the view; a record's header has its own.
   */
  headerActions?: readonly HeaderActionSkeleton[];
  /** Whether the record has the Properties panel beside its content. */
  hasProperties?: boolean;
  /** Whether the record opens with its `OutcomePanel`, with plain facts beside it. */
  hasOutcome?: boolean;
  /** A record page whose facts stand plain although the part it opens on has no outcome; by default they follow `hasOutcome`. */
  plainFacts?: boolean;
  /** Whether the record has tabs; one that opens with its `OutcomePanel` has none unless it says so. */
  hasTabs?: boolean;
  /** A record's content: sections, or the count tiles of a record that opens on its overview (ISO 27001). */
  recordBody?: "regions" | "tiles";
  /** The record's name fits one line even on a phone (a framework's), so the title bar keeps one line there too. */
  isTitleShort?: boolean;
  /** A record's trail when the screen knows it (`Breadcrumbs`, under the area's own); otherwise a placeholder line. */
  breadcrumbs?: ReactNode;
  /** The screen's drawers and dialogs, kept mounted while it loads. */
  overlays?: ReactNode;
}) {
  const insidePage = useIsInsidePage();
  // A view inside an area shell (Connectors, Audits, Privacy) has its tab row, with the filters on it, from the shell.
  const hasAreaTabs = Boolean(usePageHostContext()?.areaTabs);
  const fillRows = useFillRows(rows);
  const shellActions = useShellPageContext()?.header?.actions;
  // Below 640 px the header rearranges its actions by what they are (a menu, a lone primary on the title line, the
  // rest under it), which a placeholder cannot know: the narrow skeleton keeps the title line alone, as before.
  const narrowHeader = useIsNarrow();
  const shownActions = narrowHeader ? [] : headerActions ?? [];
  const pendingActions = shownActions.length > 0 && shellActions === undefined ? (
    <span className="oc-skeleton-header-actions oc-skeleton-pulse" aria-hidden="true">
      {shownActions.map((action, index) => (
        <Control key={index} width={action === "icon" ? "var(--size-element-sm)" : action === "primary" ? "7.5rem" : "6.5rem"} />
      ))}
    </span>
  ) : undefined;
  const pageType: PageType = kind;
  const body = (
    <PendingBox label={label}>
      {kind === "overview" ? (
        overview === "catalogue" ? <CatalogueSkeletonBody /> : <OverviewSkeletonBody tiles={tiles} />
      ) : kind === "dashboard" ? (
        <DashboardSkeletonBody setupPhases={setupPhases} />
      ) : kind === "connection" ? (
        <ConnectionPageSkeletonBody />
      ) : kind === "record" ? (
        recordBody === "tiles" ? <OverviewSkeletonBody tiles={tiles} /> : hasOutcome ? <OutcomeSkeletonBody /> : <RecordSkeletonBody />
      ) : kind === "form" ? (
        <FormSkeletonBody />
      ) : kind === "settings" ? (
        settings === "steps" ? <StepsSkeletonBody /> : <SettingsSkeletonBody rows={rows ?? 4} />
      ) : toolbar === "body-search" ? (
        <VStack gap={4}>
          <div className="oc-skeleton-body-search">
            <Control width="100%" height="var(--oc-skeleton-control)" isPill />
            <Bar width="4.5rem" height={3} />
          </div>
          <SkeletonRows count={fillRows} />
        </VStack>
      ) : (
        <SkeletonRows count={fillRows} />
      )}
    </PendingBox>
  );

  if (insidePage) return body;
  if (kind === "record") {
    return (
      <Page
        type="record"
        hideHeader={hideHeader}
        pending={{
          header: <RecordHeaderSkeleton breadcrumbs={breadcrumbs} isTitleShort={isTitleShort} />,
          summary: hasSummary ? (
            <span className="oc-skeleton-pulse" aria-hidden="true">
              <Line width="min(92%, 46rem)" />
              <Line width="70%" isNarrowOnly />
            </span>
          ) : undefined,
        }}
        plainFacts={plainFacts}
        leadFacts={plainFacts ? NO_LABELS : undefined}
        tabs={hideHeader || !hasTabs ? undefined : <RecordTabsSkeleton />}
        facts={hasProperties ? <PropertiesSkeleton /> : undefined}
        overlays={overlays}
      >
        {body}
      </Page>
    );
  }
  const headerTools = kind === "register" && !hasAreaTabs && toolbar !== "body-search" ? toolbar : "none";
  return (
    <Page
      type={pageType}
      tabs={headerTools === "tabs-count" ? <RecordTabsSkeleton /> : undefined}
      toolbar={headerTools === "tabs-count"
        ? <CountToolbarSkeleton />
        : headerTools !== "none" && <RegisterToolbarSkeleton variant={headerTools} filters={filters} hasSearch={hasSearch} />}
      plainFacts={kind === "connection"}
      leadFacts={kind === "connection" ? NO_LABELS : undefined}
      hideHeader={hideHeader}
      awaitsAreaTabs={awaitsAreaTabs}
      actions={pendingActions}
      overlays={overlays}
    >
      {body}
    </Page>
  );
}

/** Mirror the fixed search field and the foldable facet triggers at the end of a tab strip. */
export function SearchFacetsSkeleton() {
  const narrow = useIsNarrow();
  const height = narrow
    ? "calc(var(--spacing-11) + 2 * var(--border-width))"
    : "calc(var(--size-element-md) + 2 * var(--border-width))";
  return (
    <HStack className="oc-skeleton-pulse" aria-hidden="true" gap={2}>
      <Control height={height} width={narrow ? FILTER_CHIP_WIDTHS[0] : "calc(var(--spacing-12) * 4 + var(--spacing-8))"} isPill />
      <Control height={height} width={FILTER_CHIP_WIDTHS[1]} isPill />
      {!narrow && <Control height={height} width={FILTER_CHIP_WIDTHS[2]} isPill />}
    </HStack>
  );
}
