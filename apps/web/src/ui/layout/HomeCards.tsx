import { Button } from "@astryxdesign/core/Button";
import { formatCount } from "../format";
import { useTranslation } from "react-i18next";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { Mark } from "../marks/Mark";
import { ListRow, type ListRowProps } from "./Rows";
import { useId, useRef, type ReactNode } from "react";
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

/** Quiet text that may sit in a card's body: a fact under the figure, a note. */
export function HomeNote({ children }: { children?: ReactNode }) {
  return <Text type="supporting" color="secondary" display="block" hasTabularNumbers>{children}</Text>;
}

/** The fill a count's swatch and chart part take: the result palette of the check badges. */
export type HomeSwatch = "failed" | "insufficient" | "passed" | "neutral" | "rest";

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
 * the link, `facts` say what it is and until when, `action` is the page's one primary button, `children` the
 * rows of what waits for them, and `progress` under those how far they are. `headline` (`HomeHeadline`) opens the page above it.
 */
export function StartCard({ headline, title, href, facts, action, progress, children }: {
  headline?: ReactNode;
  title: string;
  href: string;
  facts?: ReactNode;
  action: ReactNode;
  progress?: ReactNode;
  children?: ReactNode;
}) {
  const id = useId();
  const card = (
    <section className="oc-start-card" aria-labelledby={id}>
      <div className="oc-start-card-head">
        <div className="oc-start-card-title">
          <h2 id={id}><Link href={href} color="inherit">{title}</Link></h2>
          {facts}
        </div>
        {action}
      </div>
      {children && <div className="oc-start-card-list">{children}</div>}
      {progress && <div className="oc-start-card-progress">{progress}</div>}
    </section>
  );
  return headline ? <div className="oc-start">{headline}{card}</div> : card;
}

/**
 * What Home opens with in place of a title: the state of the work in one sentence at display size, the late or due work
 * first (`lead`), the audit's next date after it in quiet ink (`rest`). It says counts and dates, never a verdict. The
 * page's title stays for a screen reader. Without a `lead` it holds the line's place while the counts load.
 */
export function HomeHeadline({ lead, rest }: { lead?: string; rest?: string }) {
  if (!lead) return <div className="oc-home-headline" aria-hidden="true"><Skeleton width="min(80%, 24rem)" height="1.625rem" radius={2} /></div>;
  return (
    <p className="oc-home-headline">
      {lead}{rest && <>{" "}<span className="oc-home-headline-rest">{rest}</span></>}
    </p>
  );
}

/** The page's work rows, with the first drawn as its lead surface (`HomeLeadAction`): under the tabs, or alone. */
export function HomeGroup({ children }: { children?: ReactNode }) {
  return <div className="oc-home-group">{children}</div>;
}

export type HomeTab = { key: string; label: string; count?: ReactNode; tone?: HomeTone };

/**
 * The work as one list behind pill tabs, each a kind of work with its count, so every kind is in sight and one is read
 * at a time. The first row of the list is the page's lead (`HomeLeadAction`). `footer` is the link to the rest.
 */
export function HomeTabs({ label, tabs, current, onSelect, footer, children }: {
  label: string;
  tabs: readonly HomeTab[];
  current: string;
  onSelect: (key: string) => void;
  footer?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="oc-home-tabs">
      <div className="oc-home-tab-row" role="group" aria-label={label}>
        {tabs.map((tab) => (
          <button
            key={tab.key}
            type="button"
            className="oc-home-tab"
            aria-pressed={tab.key === current}
            data-tone={tab.tone}
            onClick={() => onSelect(tab.key)}
          >
            {tab.label}
            {tab.count !== undefined && <>{" "}<span className="oc-home-tab-count">{tab.count}</span></>}
          </button>
        ))}
      </div>
      <HomeGroup>{children}</HomeGroup>
      {footer && <div className="oc-home-tab-foot">{footer}</div>}
    </div>
  );
}

export type PhaseStep = { key: string; name: string; state: "done" | "current" | "late" | "next"; note?: ReactNode };

/**
 * A process in time as a vertical list: a mark per phase on one line (checked when done, ringed when under way, in the
 * danger ink when late, hollow when it is to come), its name and its date. The state is said in words for a screen reader.
 */
export function PhaseList({ steps, label }: { steps: readonly PhaseStep[]; label: string }) {
  const { t } = useTranslation("shell-home");
  return (
    <ol className="oc-phase-list" aria-label={label}>
      {steps.map((step) => (
        <li key={step.key} className="oc-phase" data-state={step.state} aria-current={step.state === "current" ? "step" : undefined}>
          <span className="oc-phase-mark" aria-hidden="true">
            {step.state === "done" && <Icon icon="check" size="xsm" color="inherit" />}
          </span>
          <span className="oc-phase-text">
            <span className="oc-phase-name">{step.name}{step.state === "done" && <VisuallyHidden>{t("home.finished")}</VisuallyHidden>}</span>
            {step.note && <span className="oc-phase-note">{step.note}</span>}
          </span>
        </li>
      ))}
    </ol>
  );
}

/** One quiet line at the foot of the audit panel: a count that is a link to what it counts, and what is urgent in it. */
export function HomePanelLink({ href, urgent, children }: { href?: string; urgent?: ReactNode; children: ReactNode }) {
  const line = (
    <span className="oc-home-panel-line">
      <span className="oc-home-panel-line-text">{children}</span>
      {urgent && <UrgencyText tone="danger">{urgent}</UrgencyText>}
      {href && <Icon icon="chevronRight" size="sm" color="secondary" />}
    </span>
  );
  return href ? <Link href={href} color="inherit">{line}</Link> : line;
}

/**
 * The audit the program works towards, beside the work: its name, its phases with their dates (`PhaseList`) and the
 * lines that wait on someone (`HomePanelLink`). The time left is in the page's opening sentence, and is not repeated.
 */
export function HomeAuditPanel({ label, title, href, children, links }: {
  label: string;
  title: string;
  href?: string;
  children?: ReactNode;
  links?: ReactNode;
}) {
  const id = useId();
  return (
    <section className="oc-home-audit" aria-labelledby={id}>
      <div className="oc-home-audit-head">
        <h2 id={id}>{label}</h2>
        <span className="oc-home-audit-title">{href ? <Link href={href} color="inherit">{title}</Link> : title}</span>
      </div>
      {children}
      {links && <div className="oc-home-audit-links">{links}</div>}
    </section>
  );
}

/** One number with its noun, a link to what it counts when `href` is given; `swatch` is its part of the bar under it. */
export function HomeFigure({ value, unit, tone = "neutral", href, swatch }: {
  value: ReactNode;
  unit?: ReactNode;
  tone?: "danger" | "neutral";
  href?: string;
  swatch?: HomeSwatch;
}) {
  const figure = (
    <span className="oc-home-figure" data-tone={tone}>
      {swatch && <span className="oc-home-swatch" data-swatch={swatch} aria-hidden />}
      <span className="oc-home-figure-value">{value}</span>
      {unit && <>{" "}<span className="oc-home-figure-unit">{unit}</span></>}
    </span>
  );
  return href ? <Link href={href} color="inherit">{figure}</Link> : figure;
}

/**
 * The operator's Home (DESIGN.md pattern 4), in the order of the decisions made there: what is late (`headline`), what
 * to do now (`main`) with the audit it is for beside it from 1024 px (`aside`), then how the program stands as quiet
 * columns (`program`), with the setup checklist as the tall last column (`setup`) and the record under the others
 * (`activity`). Source order is the reading order at every width.
 */
export function HomeBoard({ headline, main, aside, program, programLabel, setup, activity }: {
  headline?: ReactNode;
  main?: ReactNode;
  aside?: ReactNode;
  program?: ReactNode;
  /** The program region's heading, read and not drawn: its columns have titles of their own. */
  programLabel: string;
  setup?: ReactNode;
  activity?: ReactNode;
}) {
  const id = useId();
  return (
    <div className="oc-home-board">
      {headline}
      <div className="oc-home-now">
        <div className="oc-home-now-main">{main}</div>
        {aside && <div className="oc-home-now-aside">{aside}</div>}
      </div>
      <div className="oc-home-below">
        <section className="oc-home-program" aria-labelledby={id}>
          <VisuallyHidden as="h2" id={id}>{programLabel}</VisuallyHidden>
          {program}
        </section>
        {setup && <div className="oc-home-setup">{setup}</div>}
        {activity && <div className="oc-home-activity">{activity}</div>}
      </div>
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
export function HomePanel({ children }: { children?: ReactNode }) {
  return <div className="oc-home-panel">{children}</div>;
}

/**
 * Two columns from 1024 px for a member with their own work and their own progress (the participant's My work, the public
 * demo's Home): the work, wide at the start, and beside it the coverage region. Below 1024 px one column in that order.
 * The coverage region's heading (`coverageLabel`) is read, not drawn.
 */
export function HomeFocus({ main, coverage, coverageLabel }: {
  main?: ReactNode;
  coverage?: ReactNode;
  coverageLabel: string;
}) {
  const id = useId();
  return (
    <div className="oc-home-focus-frame">
      <div className="oc-home-focus" data-has-main={main ? "true" : undefined}>
        {main && <div className="oc-home-focus-main">{main}</div>}
        <section className="oc-home-focus-coverage" aria-labelledby={id}>
          <VisuallyHidden as="h2" id={id}>{coverageLabel}</VisuallyHidden>
          {coverage}
        </section>
      </div>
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
