import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useId, useState, type ReactNode } from "react";
import { formatDate, parseInstant } from "../format";
import "../ui.css";
import "./home-cards.css";

/**
 * Home's cards (DESIGN.md pattern 4, card direction of 16 Dec 2026). They share the record page's section card: a
 * hairline frame, a tinted title bar with the title at 15 px semibold, and an 18 px inset, so Home and a record read as
 * one product. Screens pass content only; every space and frame lives here and in `home-cards.css`.
 */

/** What a card or group is about, as its accent: `danger` for late work, `attention` for work due now. */
export type HomeTone = "danger" | "attention" | "neutral";

/** A count beside a title, as a quiet pill; tinted when the tone says the count is late or due. */
function CountPill({ count, tone = "neutral" }: { count: number; tone?: HomeTone }) {
  return <span className="oc-home-count" data-tone={tone}>{count}</span>;
}

/**
 * One card: a region named by its title. `count` sits beside the title, `meta` is one quiet fact after it, `actions`
 * end the bar. `isFlush` lets a list's rows reach the card's inner edge (their hover fill needs the inset itself).
 * `footer` is a hairline-separated line at the bottom (a link to the rest).
 */
export function HomeCard({
  title,
  headingId,
  level = 2,
  count,
  tone,
  meta,
  actions,
  footer,
  isFlush = false,
  "aria-busy": ariaBusy,
  children,
}: {
  title: string;
  headingId?: string;
  level?: 2 | 3;
  count?: number;
  tone?: HomeTone;
  meta?: ReactNode;
  actions?: ReactNode;
  footer?: ReactNode;
  isFlush?: boolean;
  "aria-busy"?: boolean;
  children?: ReactNode;
}) {
  const generatedId = useId();
  const id = headingId ?? generatedId;
  return (
    <section className="oc-home-card" data-tone={tone} aria-labelledby={id} aria-busy={ariaBusy || undefined}>
      <div className="oc-home-card-head">
        <span className="oc-home-card-title">
          <Text as={level === 2 ? "h2" : "h3"} id={id} type="label" weight="semibold" display="block">{title}</Text>
          {count !== undefined && <CountPill count={count} tone={tone} />}
          {meta && <Text type="supporting" color="secondary" hasTabularNumbers>{meta}</Text>}
        </span>
        {actions && <span className="oc-home-card-actions">{actions}</span>}
      </div>
      <div className="oc-home-card-body" data-flush={isFlush ? "true" : undefined}>{children}</div>
      {footer && <div className="oc-home-card-foot">{footer}</div>}
    </section>
  );
}

/**
 * One group of work that folds: its label and count are the trigger (a heading holding a button, so the group is
 * named in the outline and its state is announced). `framed` draws it as a card of its own with the tinted bar as the
 * trigger; otherwise it is a band inside a card, apart from the band above by a hairline. `footer` ends the group.
 */
export function HomeGroup({
  label,
  count,
  tone = "neutral",
  defaultIsOpen = true,
  framed = false,
  footer,
  children,
}: {
  label: string;
  count?: number;
  tone?: HomeTone;
  defaultIsOpen?: boolean;
  framed?: boolean;
  footer?: ReactNode;
  children?: ReactNode;
}) {
  const [isOpen, setIsOpen] = useState(defaultIsOpen);
  const bodyId = useId();
  const headId = useId();
  return (
    <div role="group" className="oc-home-group" data-framed={framed ? "true" : undefined} data-tone={tone} data-open={isOpen ? "true" : "false"} aria-labelledby={headId}>
      <h3 className="oc-home-group-head" id={headId}>
        <button type="button" className="oc-home-group-trigger" aria-expanded={isOpen} aria-controls={bodyId} onClick={() => setIsOpen(!isOpen)}>
          <Icon icon={isOpen ? "chevronDown" : "chevronRight"} size="sm" color="secondary" />
          <span className="oc-home-group-label">{label}</span>
          {count !== undefined && <>{" "}<CountPill count={count} tone={tone} /></>}
        </button>
      </h3>
      <div id={bodyId} className="oc-home-group-body" hidden={!isOpen}>
        {isOpen && children}
        {isOpen && footer && <div className="oc-home-group-foot">{footer}</div>}
      </div>
    </div>
  );
}

/** A card's large figure: the number, then its unit in secondary ink ("15 days left"). */
export function HomeFigure({ value, unit, tone = "neutral" }: { value: ReactNode; unit?: ReactNode; tone?: HomeTone }) {
  return (
    <span className="oc-home-figure" data-tone={tone}>
      <span className="oc-home-figure-value">{value}</span>
      {unit && <>{" "}<span className="oc-home-figure-unit">{unit}</span></>}
    </span>
  );
}

/** Quiet text that may sit in a card's body: a fact under the figure, a note. */
export function HomeNote({ children }: { children?: ReactNode }) {
  return <Text type="supporting" color="secondary" display="block" hasTabularNumbers>{children}</Text>;
}

/** The fill a count's swatch and chart part take: the result palette of the check badges. */
export type HomeSwatch = "failed" | "insufficient" | "passed" | "neutral" | "danger" | "attention";

export type HomeStat = {
  key: string;
  label: ReactNode;
  count: number;
  /** The list behind the count; left out for a member who cannot open it. */
  href?: string;
  /** The link's whole name for a screen reader ("Failed: 271 of 1329 checks"). */
  linkLabel?: string;
  swatch?: HomeSwatch;
  /** Ink of the count: a late count reads in the danger tone. */
  tone?: HomeTone;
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
            <span className="oc-home-stat-count" data-tone={item.tone}>{item.count.toLocaleString("en-GB")}</span>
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
 * A process in steps as one horizontal track: a short bar per step (filled when done, accented for the current one)
 * with the step's name under it. On a phone only the current step's name shows, with "2 of 4" beside it.
 */
export function PhaseTrack({ steps, current, label }: { steps: readonly string[]; current: number; label: string }) {
  return (
    <div className="oc-home-phases">
      <ol className="oc-home-phase-track" aria-label={label}>
        {steps.map((step, index) => {
          const state = index < current ? "done" : index === current ? "current" : "next";
          return (
            <li key={step} className="oc-home-phase" data-state={state} aria-current={state === "current" ? "step" : undefined}>
              <span className="oc-home-phase-bar" aria-hidden />
              <span className="oc-home-phase-name">
                {step}
                {state === "done" && <VisuallyHidden> (done)</VisuallyHidden>}
              </span>
            </li>
          );
        })}
      </ol>
      {current < steps.length && (
        <span className="oc-home-phase-now" aria-hidden>
          {steps[current]} · {current + 1} of {steps.length}
        </span>
      )}
    </div>
  );
}

/** A framework's (or another share's) line: its name and the figure at the end, a bar, then the count it stands for. */
export function MeterLine({ name, figure, bar, detail }: { name: ReactNode; figure?: ReactNode; bar: ReactNode; detail?: ReactNode }) {
  return (
    <div className="oc-home-meter">
      <span className="oc-home-meter-head">
        <span className="oc-home-meter-name">{name}</span>
        {figure && <Text type="supporting" weight="medium" hasTabularNumbers>{figure}</Text>}
      </span>
      {bar}
      {detail && <Text type="supporting" color="secondary" hasTabularNumbers>{detail}</Text>}
    </div>
  );
}

/** Several meter lines, apart at the card's inner rhythm. */
export function MeterList({ label, children }: { label: string; children?: ReactNode }) {
  return <div className="oc-home-meters" role="group" aria-label={label}>{children}</div>;
}

/**
 * How late or near a piece of work is, as one short phrase at the end of its row: late in the danger ink, due today in
 * the attention ink, anything else plain.
 */
export function UrgencyText({ tone = "neutral", dueOn, children }: { tone?: HomeTone; dueOn?: string; children?: ReactNode }) {
  if (dueOn && parseInstant(dueOn)) {
    // "10 days late" keeps the date it counts from, for a screen reader and on hover.
    return <time className="oc-urgency" data-tone={tone} dateTime={dueOn} title={`Due ${formatDate(dueOn)}`}>{children}</time>;
  }
  return <span className="oc-urgency" data-tone={tone}>{children}</span>;
}

/**
 * A titled stack of cards with no frame of its own: the heading and its link sit on the page above the cards they
 * name (Home's work, each group of it a card). The heading names the region.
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
 * Home in focus (variant B). From 1024 px two columns from the top: the work, each group of it a card, wide at the
 * start, and beside it a rail of the program's cards (the next audit, the coverage region with the checks and the
 * frameworks, the setup checklist) that stays in view while the work scrolls on a screen tall enough to hold it. The
 * recent record follows the work. Below 1024 px one column: the next audit first (`lead`), then the work, the coverage
 * region, setup and the recent record.
 *
 * Source order is the wide layout's (the work, then the rail, then the recent record), so Tab goes down the work and
 * then down the rail; the next audit's place before the work on a phone is the grid's alone (as Home's columns were).
 * The coverage region's heading (`coverageLabel`) is read, not drawn.
 */
export function HomeFocus({ lead, main, coverage, coverageLabel, setup, activity }: {
  lead?: ReactNode;
  main?: ReactNode;
  coverage?: ReactNode;
  coverageLabel: string;
  setup?: ReactNode;
  activity?: ReactNode;
}) {
  const id = useId();
  return (
    <div className="oc-home-focus" data-has-main={main ? "true" : undefined}>
      {main && <div className="oc-home-focus-main">{main}</div>}
      <div className="oc-home-focus-rail">
        {lead && <div className="oc-home-focus-lead">{lead}</div>}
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
