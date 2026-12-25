import { ChevronRight } from "lucide-react";
import type { ReactNode } from "react";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../DateText";
import { GroupMark } from "./GroupMark";
import "./outcome-panel.css";

/** A written date in any of our languages, or days of one month: "22 Mar 2027", "22. März 2027", "22 de mar. de 2027", "1 – 7 Oct 2026". */
const WRITTEN_DATE = /(?:\d{1,2}\.?\s?[–-]\s?)?\d{1,2}\.? (?:de )?\p{L}+\.? (?:de )?\d{4}/gu;

/** Keeps a date on one line, so a sentence never breaks between its day and its month. */
function keepDatesWhole(sentence: string): string {
  return sentence.replace(WRITTEN_DATE, (date) => date.replace(/\s/g, "\u00a0").replace(/[–-]/g, "$&\u2060"));
}

/**
 * A record's answer in one panel, the first thing on its page: a sentence that says what happened or what needs doing,
 * said from the record's own data and never only what the badge beside the title says, then the bar that shows it (`SegmentedBar isLead`) and, for a record that went
 * through steps, `OutcomeSteps`. `lead` is the answer in primary ink, `rest` follows in secondary ink. A fact the data
 * does not hold is said to be missing, never left to read as good news, and the sentence never gives a verdict on
 * compliance. Work to do under the panel stays in sight with `isSlim`, which holds the sentence and the bar only.
 */
export function OutcomePanel({ lead, rest, isSlim = false, children }: {
  lead: string;
  rest?: string;
  isSlim?: boolean;
  children?: ReactNode;
}) {
  return (
    <div className="oc-outcome-panel" data-slim={isSlim || undefined}>
      <p className="oc-outcome-sentence">{keepDatesWhole(lead)}{rest && <>{" "}<span>{keepDatesWhole(rest)}</span></>}</p>
      {children}
    </div>
  );
}

/** What the sentence rests on, and the buttons that act on it, inside the panel. */
export function OutcomeDetails({ children }: { children: ReactNode }) {
  return <div className="oc-outcome-details">{children}</div>;
}

type OutcomeTarget = { sectionId: string } | { href: string; isCurrent?: boolean } | { onSelect: () => void };

export type OutcomeStep = {
  key: string;
  label: string;
  /**
   * `late` is a step whose day has passed without it. A late step, and one not started that has no day
   * yet, says so in words under its name; a `note` that says it better ("7 days late") takes their place on screen.
   */
  state: "done" | "now" | "todo" | "late";
  /** The day it happened, or the day the step names itself, such as a next review. */
  date?: string | null;
  /** The `date` of an open step is its deadline, and says so ("Due 14 Dec 2026"): alone it reads as the day it was done. */
  isDue?: boolean;
  /** Who did it, or what it waits for. */
  note?: ReactNode;
  /** Where the step's name goes: the `id` of a section on this page, an address, or an action. Without one it is text. */
  target?: OutcomeTarget;
};

/**
 * Brings a section of this page into view and hands it the keyboard. `isArrival` is a link from another page: it lands
 * there at once, so what still loads above the section does not move the page past it.
 */
export function goToSection(sectionId: string, { isArrival = false } = {}) {
  const section = document.getElementById(sectionId);
  if (!section) return;
  const isStill = isArrival || window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  section.scrollIntoView({ behavior: isStill ? "auto" : "smooth", block: "start" });
  section.focus({ preventScroll: true });
}

function TargetText({ className, target, children }: { className: string; target?: OutcomeTarget; children: ReactNode }) {
  if (!target) return <span className={className}>{children}</span>;
  if ("href" in target) return <a className={className} href={target.href} aria-current={target.isCurrent ? "true" : undefined}>{children}</a>;
  const select = "sectionId" in target ? () => goToSection(target.sectionId) : target.onSelect;
  return <button type="button" className={className} onClick={select}>{children}</button>;
}

/**
 * What the answer leaves open, in the attention ink under the bar, so a good-looking result never hides it. Each count
 * stands alone and goes to the records it counts. Nothing is drawn when nothing is open.
 */
export function OutcomeAttention({ items }: { items: readonly { key: string; label: string; target?: OutcomeTarget }[] }) {
  if (items.length === 0) return null;
  return (
    <div className="oc-outcome-attention">
      {items.map(({ key, label, target }) => (
        <TargetText key={key} className="oc-outcome-attention-text" target={target}>
          <GroupMark tone="attention" />
          <span>{label}{target && <ChevronRight className="oc-outcome-attention-go" aria-hidden="true" />}</span>
        </TargetText>
      ))}
    </div>
  );
}

/**
 * What a record went through or still has ahead, first to last: across the panel, or down it on a phone. `action` is
 * the one quiet button that changes the steps themselves, such as their dates.
 */
export function OutcomeSteps({ label, steps, action }: { label: string; steps: readonly OutcomeStep[]; action?: ReactNode }) {
  const { t } = useTranslation("shell-home");
  const states = { done: t("home.done"), now: null, todo: t("home.notStarted"), late: t("stepLate") };
  const list = (
    <ol className="oc-outcome-steps" role="list" aria-label={label}>
      {steps.map((step) => (
        <li key={step.key} data-state={step.state} aria-current={step.state === "now" ? "step" : undefined}>
          <TargetText className="oc-outcome-step-label" target={step.target}>{step.label}</TargetText>
          {states[step.state] && !(step.state === "todo" && step.date && !step.note) && (step.state === "done" || step.note
            ? <VisuallyHidden>{states[step.state]}</VisuallyHidden>
            : <span className="oc-outcome-step-note">{states[step.state]}</span>)}
          {step.date && (
            <span className="oc-outcome-step-date">
              {step.isDue && step.state !== "done"
                ? <Trans ns="shell-home" i18nKey="stepDue" components={{ date: <DateText value={step.date} /> }} />
                : <DateText value={step.date} />}
            </span>
          )}
          {step.note && <span className="oc-outcome-step-note"><bdi>{step.note}</bdi></span>}
        </li>
      ))}
    </ol>
  );
  return action ? <>{list}<div className="oc-outcome-steps-action">{action}</div></> : list;
}

/** A titled part of a record's page under the panel, which a step can go to. */
export function OutcomeSection({ id, title, children }: { id?: string; title: string; children: ReactNode }) {
  return (
    <section className="oc-outcome-section" id={id} tabIndex={id ? -1 : undefined} aria-label={title}>
      <h2>{title}</h2>
      {children}
    </section>
  );
}

/** The page under the panel: its groups and sections, evenly apart. */
export function OutcomeBody({ children }: { children: ReactNode }) {
  return <div className="oc-outcome-body">{children}</div>;
}
