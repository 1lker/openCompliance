import { Button } from "@astryxdesign/core/Button";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { ChevronRight, Clock, FileText } from "lucide-react";
import { useId, type ReactNode } from "react";
import { DateText } from "../DateText";
import { GroupMark, type GroupTone } from "./GroupMark";
import "./proof-rows.css";

/**
 * One thing a record rests on or still waits for, as a row of a `DecisionGroup`: its state as a mark, its name with one
 * quiet line, then the state in words with its day. The row's name opens it (`href` or `onOpen`); an `action` is the one
 * thing that would settle it, and a `menu` holds the rest. The mark repeats the state's words, so it has no name.
 */
export function ProofRow({ tone, isTimed = false, isFile = false, title, detail, body, state, date, withTime = false, dateLink, href, onOpen, openHint, action, menu }: {
  tone: GroupTone;
  /** A day has passed or is near: a clock takes the place of the mark. */
  isTimed?: boolean;
  /** A file that has no state of its own: a document takes the place of the mark. */
  isFile?: boolean;
  /** The row's name; a run is named by its time, as a `DateText`. */
  title: ReactNode;
  detail?: ReactNode;
  /** What belongs to the row and can be pressed on its own, such as its file. */
  body?: ReactNode;
  state?: ReactNode;
  date?: string | null;
  /** The time of day stands beside the day, where a source is read more than once a day. */
  withTime?: boolean;
  /** Where the day itself goes, when that is not where the row goes: the check behind a test's result. */
  dateLink?: { href: string; label: string };
  href?: string;
  onOpen?: () => void;
  /** What pressing the name does, where the name alone does not say it (`View history`). */
  openHint?: string;
  action?: { label: string; onClick?: () => void; href?: string; isDisabled?: boolean };
  menu?: ReactNode;
}) {
  const titleId = useId();
  const name = <bdi>{title}</bdi>;
  return (
    <li className="oc-proof-row" data-tone={tone}>
      <span className="oc-proof-mark">{isTimed ? <Clock aria-hidden="true" /> : isFile ? <FileText aria-hidden="true" /> : <GroupMark tone={tone} />}</span>
      <div className="oc-proof-name">
        {href ? <a id={titleId} className="oc-proof-title" href={href}>{name}</a>
          : onOpen ? <button id={titleId} type="button" className="oc-proof-title" title={openHint} onClick={onOpen}>{name}</button>
            : <span id={titleId} className="oc-proof-title">{name}</span>}
        {detail && <span className="oc-proof-detail">{detail}</span>}
        {body && <div className="oc-proof-body">{body}</div>}
      </div>
      <span className="oc-proof-state">
        {state && <span className="oc-proof-word">{state}</span>}
        {date && <>{" "}{dateLink
          ? <a className="oc-proof-date" href={dateLink.href} title={dateLink.label} aria-describedby={titleId}><DateText value={date} withTime={withTime} /><VisuallyHidden>{` · ${dateLink.label}`}</VisuallyHidden></a>
          : <DateText value={date} withTime={withTime} />}</>}
      </span>
      <span className="oc-proof-end">
        {action && <Button size="sm" variant="secondary" label={action.label} aria-describedby={titleId}
          isDisabled={action.isDisabled} href={action.href} onClick={action.onClick} />}
        {menu ?? (!action && href && <ChevronRight className="oc-proof-go" aria-hidden="true" />)}
      </span>
    </li>
  );
}

/** Proof rows inside a `Region` that pages through them, where a `DecisionGroup` can't hold them. */
export function ProofList({ label, children }: { label: string; children: ReactNode }) {
  return <ul className="oc-proof-list" role="list" aria-label={label}>{children}</ul>;
}
