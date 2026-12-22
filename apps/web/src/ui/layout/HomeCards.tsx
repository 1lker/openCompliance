import { Button } from "@astryxdesign/core/Button";
import { formatCount } from "../format";
import { useTranslation } from "react-i18next";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { Mark } from "../marks/Mark";
import { GroupBand, ListRow, type ListRowProps } from "./Rows";
import { useId, useRef, type ReactNode } from "react";
import type { OcIconName } from "../icons";
import { GroupMark } from "./GroupMark";
import { isPlainLinkClick } from "../plainLinkClick";
import "../ui.css";
import "./home-cards.css";

/**
 * Home's cards (DESIGN.md pattern 4). A hairline frame on the surface with the title semibold on the card's own
 * surface, with no tinted bar, so Home reads as open as the registers. Screens pass content only; every space and
 * frame lives here and in `home-cards.css`.
 */

/** What a card or group is about, as its accent: `danger` for late work, `attention` for work due now. */
export type HomeTone = "danger" | "attention" | "neutral";

/**
 * One card: a region named by its title. `meta` is one quiet fact after the title, `actions` end the bar. `footer` is a
 * hairline-separated line at the bottom (a link to the rest).
 */
export function HomeCard({
  title,
  headingId,
  level = 2,
  meta,
  actions,
  footer,
  children,
}: {
  title: string;
  headingId?: string;
  level?: 2 | 3;
  meta?: ReactNode;
  actions?: ReactNode;
  footer?: ReactNode;
  children?: ReactNode;
}) {
  const generatedId = useId();
  const id = headingId ?? generatedId;
  return (
    <section className="oc-home-card" aria-labelledby={id}>
      <div className="oc-home-card-head">
        <span className="oc-home-card-title">
          <Text as={level === 2 ? "h2" : "h3"} id={id} type="label" weight="semibold" display="block">{title}</Text>
          {meta && <Text type="supporting" color="secondary" hasTabularNumbers>{meta}</Text>}
        </span>
        {actions && <span className="oc-home-card-actions">{actions}</span>}
      </div>
      <div className="oc-home-card-body">{children}</div>
      {footer && <div className="oc-home-card-foot">{footer}</div>}
    </section>
  );
}

/**
 * One group of work that folds: its label and count are the trigger (a heading holding a button, so the group is
 * named in the outline and its state is announced). Its header is a filled band with no line (Linear's group header,
 * as every folding group: `RowSection`): the chevron, the mark in the group's tone, the label and its count in quiet ink. `action` sits beside the trigger.
 */
export function HomeGroup({
  label,
  count,
  tone = "neutral",
  isOpen,
  onOpenChange,
  action,
  children,
}: {
  label: string;
  count?: number;
  tone?: HomeTone;
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
  action?: ReactNode;
  children?: ReactNode;
}) {
  const bodyId = useId();
  const headId = useId();
  return (
    <div role="group" className="oc-home-group" data-tone={tone} data-open={isOpen ? "true" : "false"} aria-labelledby={headId}>
      <h3 className="oc-home-group-head" id={headId}>
        <button type="button" className="oc-home-group-trigger" aria-expanded={isOpen} aria-controls={bodyId} onClick={() => onOpenChange(!isOpen)}>
          <GroupBand
            leading={<><Icon icon={isOpen ? "chevronDown" : "chevronRight"} size="sm" color="secondary" /><GroupMark tone={tone} /></>}
            label={label}
            count={count !== undefined ? formatCount(count) : undefined}
          />
        </button>
        {isOpen && action}
      </h3>
      <div id={bodyId} className="oc-home-group-body" hidden={!isOpen}>
        {isOpen && children}
      </div>
    </div>
  );
}

/** Quiet text that may sit in a card's body: a fact under the figure, a note. */
export function HomeNote({ children }: { children?: ReactNode }) {
  return <Text type="supporting" color="secondary" display="block" hasTabularNumbers>{children}</Text>;
}

/** The fill a count's swatch and chart part take: the result palette of the check badges. */
export type HomeSwatch = "failed" | "insufficient" | "passed" | "neutral";

export type HomeStat = {
  key: string;
  label: ReactNode;
  count: number;
  /** The list behind the count; left out for a member who cannot open it. */
  href?: string;
  /** The link's whole name for a screen reader ("Failed: 271 of 1329 checks"). */
  linkLabel?: string;
  swatch?: HomeSwatch;
};

/**
 * Counts as a short list, one line each: an optional swatch, the label, the count at the end; the whole line is the
 * link to the records counted. Used as a chart's legend and for a card of counts.
 */
export function StatLines({ items, label }: { items: readonly HomeStat[]; label: string }) {
  return (
    <ul className="oc-home-stats" role="group" aria-label={label}>
      {items.map((item) => {
        const line = (
          <span className="oc-home-stat-line">
            {item.swatch && <span className="oc-home-swatch" data-swatch={item.swatch} aria-hidden />}
            <span className="oc-home-stat-label">{item.label}</span>
            <span className="oc-home-stat-count">{formatCount(item.count)}</span>
          </span>
        );
        return (
          <li key={item.key} className="oc-home-stat">
            {item.href ? <Link href={item.href} color="inherit" label={item.linkLabel}>{line}</Link> : line}
          </li>
        );
      })}
    </ul>
  );
}

/** The parts of a `StackedBar` in words, each with its swatch, name and count. */
export function HomeLegend({ parts }: { parts: readonly { key: string; label: string; count: number; swatch: HomeSwatch }[] }) {
  return (
    <span className="oc-home-legend">
      {parts.map((part) => (
        <span key={part.key} className="oc-home-legend-item">
          <span className="oc-home-swatch" data-swatch={part.swatch} aria-hidden="true" />
          {part.label} <strong>{formatCount(part.count)}</strong>
        </span>
      ))}
    </span>
  );
}

/**
 * One total split into parts as a single bar, each part in its swatch's fill, with a hairline between parts. It is a
 * picture of the count lines under it, hidden from assistive technology, which reads the lines.
 */
export function StackedBar({ parts }: { parts: readonly { key: string; count: number; swatch: HomeSwatch }[] }) {
  const total = parts.reduce((sum, part) => sum + part.count, 0);
  const drawn = parts.filter((part) => part.count > 0);
  // A hairline of the card between parts, in the bar's own units (the bar is 1000 wide).
  const gap = drawn.length > 1 ? 4 : 0;
  let x = 0;
  return (
    <svg className="oc-home-stacked" viewBox="0 0 1000 10" preserveAspectRatio="none" aria-hidden>
      <rect x={0} y={0} width={1000} height={10} className="oc-home-stacked-track" />
      {total > 0 && drawn.map((part, index) => {
        const width = (part.count / total) * 1000;
        const rect = (
          <rect
            key={part.key}
            x={x}
            y={0}
            width={Math.max(4, width - (index < drawn.length - 1 ? gap : 0))}
            height={10}
            className="oc-home-stacked-part"
            data-swatch={part.swatch}
          />
        );
        x += width;
        return rect;
      })}
    </svg>
  );
}

/**
 * The legend of a `StackedBar` outside Home: each part as swatch, count, label. The parts share equal columns, as many
 * as fit (four across a record card, one on a phone), so swatches and counts line up at every width.
 */
export function StatLegend({ items, label }: { items: readonly { key: string; label: ReactNode; count: number; swatch: HomeSwatch }[]; label: string }) {
  return (
    <ul className="oc-stat-legend" role="list" aria-label={label}>
      {items.map((item) => (
        <li key={item.key} className="oc-stat-legend-item">
          <span className="oc-home-swatch" data-swatch={item.swatch} aria-hidden />
          <span className="oc-stat-legend-count">{formatCount(item.count)}</span>
          <span className="oc-stat-legend-label">{item.label}</span>
        </li>
      ))}
    </ul>
  );
}

/**
 * A process in steps as one horizontal track: a short bar per step (filled when done, accented for one under way,
 * in the danger fill for a late one) with the step's name under it. On a phone, and always with more
 * than four steps, only the current step's name shows, with "2 of 4" beside it. `note` is one quiet line under the
 * track: what comes next.
 */
export function PhaseTrack({ steps, current, label, states, note }: {
  steps: readonly string[];
  /** The step named under the track. Without `states`, the steps before it are done and the ones after it are next. */
  current: number;
  label: string;
  /** Each step's own state, for a plan whose phases overlap: more than one can be under way, and any can be late. */
  states?: readonly ("done" | "current" | "late" | "next")[];
  note?: ReactNode;
}) {
  const { t } = useTranslation("shell-home");
  return (
    <div className="oc-home-phases" data-compact={steps.length > 4 ? "true" : undefined}>
      <ol className="oc-home-phase-track" aria-label={label}>
        {steps.map((step, index) => {
          const own = states?.[index] ?? (index < current ? "done" : index === current ? "current" : "next");
          const state = own === "late" ? "current" : own;
          return (
            <li
              key={step}
              className="oc-home-phase"
              data-state={state}
              data-late={own === "late" ? "true" : undefined}
              aria-current={index === current ? "step" : undefined}
            >
              <span className="oc-home-phase-bar" aria-hidden />
              <span className="oc-home-phase-name">
                {step}
                {state === "done" && <VisuallyHidden>{t("home.finished")}</VisuallyHidden>}
              </span>
            </li>
          );
        })}
      </ol>
      {current < steps.length && (
        <span className="oc-home-phase-now" aria-hidden>
          {t("home.phase", { step: steps[current], current: formatCount(current + 1), total: formatCount(steps.length) })}
        </span>
      )}
      {note && <span className="oc-home-phase-note">{note}</span>}
    </div>
  );
}

/** A framework's (or another share's) line: its name and the figure at the end, a bar, then the count it stands for. */
export function MeterLine({ name, figure, bar, detail, inlineCount }: {
  name: ReactNode;
  figure?: ReactNode;
  bar: ReactNode;
  detail?: ReactNode;
  inlineCount?: string;
}) {
  return (
    <div className="oc-home-meter" data-inline={inlineCount ? true : undefined}>
      <span className="oc-home-meter-head">
        <span className="oc-home-meter-name">{name}</span>
        {figure && <Text type="supporting" weight="medium" hasTabularNumbers>{figure}</Text>}
      </span>
      {bar}
      {inlineCount && <Text type="supporting" hasTabularNumbers>{inlineCount}</Text>}
      {detail && <Text type="supporting" color="secondary" hasTabularNumbers>{detail}</Text>}
    </div>
  );
}

/**
 * Several meter lines, apart at the card's inner rhythm. With `heading` the list is a named part of a card that holds
 * more than one: the name stands above its lines, and a hairline parts it from the list before it.
 */
export function MeterList({ label, heading, children }: { label: string; heading?: ReactNode; children?: ReactNode }) {
  return (
    <div className="oc-home-meters" role="group" aria-label={label} data-headed={heading ? "true" : undefined}>
      {heading && <Text type="supporting" color="secondary" weight="medium">{heading}</Text>}
      {children}
    </div>
  );
}

/**
 * How late or near a piece of work is, as one short phrase at the end of its row: late in the danger ink, due today in
 * the attention ink, anything else plain. A relative phrase never stands alone: the row puts the date it counts from
 * on its meta line (`Due 6 Dec 2026`, DESIGN.md time states).
 */
export function UrgencyText({ tone = "neutral", children }: { tone?: HomeTone; children?: ReactNode }) {
  return <span className="oc-urgency" data-tone={tone}>{children}</span>;
}

/**
 * The end of the row Home says to start with: its action as the page's one primary button. The row that holds it stands
 * on the soft surface (`home-cards.css`), in its place at the top of its own group, so nothing is listed twice.
 */
export function HomeLeadAction({ label, title, isPrimary = true, href, onClick }: {
  label: string;
  /** The record the button acts on, for its accessible name ("Upload evidence: Access review Q4"). */
  title: string;
  /** Off where another row of the page already carries the primary action. */
  isPrimary?: boolean;
  href: string;
  /** Opens the record in place on a plain click; a modified click follows `href`. */
  onClick?: () => void;
}) {
  return (
    <span className="oc-home-lead-end">
      <Button
        variant={isPrimary ? "primary" : "secondary"}
        label={`${label}: ${title}`}
        href={href}
        onClick={onClick && ((event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          onClick();
        })}
      >
        {label}
      </Button>
    </span>
  );
}

/**
 * What an outside role's My work opens with (DESIGN.md pattern 6): the one record they were invited for. Its title is
 * the link, `facts` say what it is and until when, `action` is the page's one primary button, `progress` how far they
 * are, and `children` the rows of what waits for them.
 */
export function StartCard({ title, href, facts, action, progress, children }: {
  title: string;
  href: string;
  facts?: ReactNode;
  action: ReactNode;
  progress?: ReactNode;
  children?: ReactNode;
}) {
  const id = useId();
  return (
    <section className="oc-start-card" aria-labelledby={id}>
      <div className="oc-start-card-head">
        <div className="oc-start-card-title">
          <h2 id={id}><Link href={href} color="inherit">{title}</Link></h2>
          {facts}
        </div>
        {action}
      </div>
      {progress && <div className="oc-start-card-progress">{progress}</div>}
      {children && <div className="oc-start-card-list">{children}</div>}
    </section>
  );
}

/** What a summary tile's figure says: `danger` for late or failed work, plain otherwise. */
export type HomeSummaryTone = "danger" | "neutral";

/**
 * Home's summary band: the few figures that say how the program stands, side by side in one frame with a hairline
 * between them (two by two on a phone). Each tile is a count with its noun, never a score.
 */
export function HomeSummary({ label, children }: { label: string; children?: ReactNode }) {
  return <section className="oc-home-summary" aria-label={label}>{children}</section>;
}

/**
 * One figure of the summary band: a quiet label, the figure with its unit, then a few quiet lines (`details`) and
 * a small chart (`chart`). With `href` the whole tile is the link to the records counted.
 */
export function HomeSummaryTile({ label, icon, value, unit, featured, tone = "neutral", details, chart, action, href, linkLabel }: {
  label: string;
  /** What the figure counts, as an icon on a tile beside the label. */
  icon?: OcIconName;
  value?: ReactNode;
  unit?: ReactNode;
  /** Give a wide timeline its own row when the summary is narrow. */
  featured?: boolean;
  tone?: HomeSummaryTone;
  /** One line each; absent lines (`false`, `null`) are left out. */
  details?: readonly ReactNode[];
  chart?: ReactNode;
  /** One quiet link under the tile's own link (`Open Evidence`), for a second place to go. */
  action?: ReactNode;
  href?: string;
  /** The link's whole name for a screen reader ("Overdue: 5 items"). */
  linkLabel?: string;
}) {
  const lines = (details ?? []).filter((line) => line !== false && line !== null && line !== undefined);
  const body = (
    <span className="oc-home-summary-tile-body">
      <span className="oc-home-summary-label">
        {icon && <span className="oc-kind-tile" data-tint={tone === "danger" ? undefined : "violet"} data-tone={tone} aria-hidden="true"><Icon icon={icon} size="sm" color="inherit" /></span>}
        {label}
      </span>
      {value !== undefined && (
        <span className="oc-home-figure" data-tone={tone}>
          <span className="oc-home-figure-value">{value}</span>
          {unit && <>{" "}<span className="oc-home-figure-unit">{unit}</span></>}
        </span>
      )}
      {lines.length > 0 && (
        <span className="oc-home-summary-detail">
          {lines.map((line, index) => <span key={index}>{line}</span>)}
        </span>
      )}
      {chart && <span className="oc-home-summary-chart">{chart}</span>}
    </span>
  );
  return (
    <div className="oc-home-summary-tile" data-featured={featured || undefined}>
      {href ? <Link href={href} color="inherit" label={linkLabel}>{body}</Link> : body}
      {action && <span className="oc-home-summary-action">{action}</span>}
    </div>
  );
}

/**
 * The heading names the region. On the operator dashboard one frame contains the heading and all work groups.
 */
export function HomeStack({ title, headingId, meta, actions, children }: {
  title: string;
  headingId?: string;
  meta?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  const generatedId = useId();
  const id = headingId ?? generatedId;
  return (
    <section className="oc-home-stack" aria-labelledby={id}>
      <div className="oc-home-stack-head">
        <span className="oc-home-stack-title">
          <Text as="h2" id={id} type="label" weight="semibold" display="block">{title}</Text>
          {meta && <Text type="supporting" color="secondary" hasTabularNumbers>{meta}</Text>}
        </span>
        {actions && <span className="oc-home-card-actions">{actions}</span>}
      </div>
      {children}
    </section>
  );
}

/** A card with no title bar: a state that stands where a stack's cards would (loading, empty), or folded groups. */
export function HomePanel({ isFlush = false, children }: { isFlush?: boolean; children?: ReactNode }) {
  return <div className="oc-home-panel" data-flush={isFlush ? "true" : undefined}>{children}</div>;
}

/**
 * Home in focus. From 1024 px two columns: the work, wide at the start, because "what do I do now" is answered first,
 * and beside it a rail: the figures (`summary`), the coverage region with the frameworks and people, then `setup`.
 * `activity` stands under the work. Below 1024 px one column: the work, the figures, the coverage region, then the rest.
 *
 * Source order is the reading order at every width, so Tab goes down the work and then the rail.
 * The coverage region's heading (`coverageLabel`) is read, not drawn.
 */
export function HomeFocus({ summary, main, coverage, coverageLabel, setup, activity }: {
  /** The figures, at the top of the rail beside the work (under it on one column). */
  summary?: ReactNode;
  main?: ReactNode;
  coverage?: ReactNode;
  coverageLabel: string;
  setup?: ReactNode;
  activity?: ReactNode;
}) {
  const id = useId();
  return (
    <div className="oc-home-focus" data-has-main={main ? "true" : undefined} data-has-summary={summary ? "true" : undefined}>
      {main && <div className="oc-home-focus-main">{main}</div>}
      <div className="oc-home-focus-rail">
        {summary && <div className="oc-home-focus-summary">{summary}</div>}
        <section className="oc-home-focus-coverage" aria-labelledby={id}>
          <VisuallyHidden as="h2" id={id}>{coverageLabel}</VisuallyHidden>
          {coverage}
        </section>
        {setup && <div className="oc-home-focus-setup">{setup}</div>}
      </div>
      {activity && <div className="oc-home-focus-activity">{activity}</div>}
    </div>
  );
}

/** The title wraps in the row. The tooltip names the full source. */
export function HomeFailedCheckRow({ title, provider, source, ...row }: Pick<ListRowProps, "titleId" | "status" | "onActivate" | "isCurrent"> & {
  href: string;
  title: string;
  provider?: string;
  source: string;
}) {
  const link = useRef<HTMLAnchorElement>(null);
  const name = <span className="oc-home-failed-title">{title}</span>;
  return (
    <>
      <ListRow
        {...row}
        triggerRef={link}
        title={provider ? <Mark inline kind="connector" id={provider}>{name}</Mark> : name}
      />
      <Tooltip anchorRef={link} content={source ? `${title} · ${source}` : title} />
    </>
  );
}
