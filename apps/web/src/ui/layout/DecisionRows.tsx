import { Button } from "@astryxdesign/core/Button";
import { KeyRound, UserRound } from "lucide-react";
import { Children, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { DescriptionTip } from "../DescriptionTip";
import { formatCount } from "../format";
import { PersonAvatar } from "../PersonAvatar";
import "./decision-rows.css";

/**
 * A group of records waiting for the same kind of decision: its name, how many there are, what the grouping rests on
 * behind an (i), and the one action that decides the whole group. Rows go in as `DecisionRow`.
 */
export function DecisionGroup({ id, title, count, hint, action, preview, empty, children }: {
  /** Lets a step of the page's `OutcomePanel` go to the group. */
  id?: string;
  title: string;
  count: number;
  hint?: string;
  action?: ReactNode;
  /** How many rows show before the rest is one press away. */
  preview?: number;
  /** Says what is missing when the group holds nothing, so an empty group is never mistaken for one left out. */
  empty?: string;
  children?: ReactNode;
}) {
  const { t } = useTranslation("shell-home");
  const headingId = useId();
  const [showsAll, setShowsAll] = useState(false);
  const rows = Children.toArray(children);
  // "Show more" goes away once pressed, so the first row it brought takes the focus it held.
  const list = useRef<HTMLUListElement>(null);
  useLayoutEffect(() => {
    if (!showsAll || preview === undefined) return;
    const row = list.current?.children[preview];
    if (!(row instanceof HTMLElement)) return;
    row.tabIndex = -1;
    row.focus();
    // Only the press moves focus: a later change of the list leaves it where the reader put it.
  }, [showsAll]);
  const isCut = preview !== undefined && !showsAll && rows.length > preview + 1;
  return (
    <section className="oc-decision-group" id={id} tabIndex={id ? -1 : undefined} aria-labelledby={headingId}>
      <div className="oc-decision-group-head">
        <h2 id={headingId}>{title}</h2>
        <span className="oc-decision-count">{formatCount(count)}</span>
        {hint && <DescriptionTip title={title} description={hint} />}
        {action && <span className="oc-decision-group-action">{action}</span>}
      </div>
      {rows.length === 0 && empty
        ? <p className="oc-decision-empty">{empty}</p>
        : <ul ref={list} role="list">{isCut ? rows.slice(0, preview) : rows}</ul>}
      {isCut && (
        <div className="oc-decision-more">
          <Button variant="ghost" size="sm" label={t("showMoreRows", { value: formatCount(rows.length - preview) })} onClick={() => setShowsAll(true)} />
        </div>
      )}
    </section>
  );
}

/**
 * One record to decide on, read left to right: who or what it is, what it holds, what stands out about it, and the
 * decision in the same place on every row. On a phone the four stand under one another.
 */
export function DecisionRow({ person, isService = false, title, detail, holds, note, facts, end, isBusy }: {
  /** The person's name behind the initials; an account whose name nobody gave shows a plain figure in the same place. */
  person?: string;
  /** An account a program uses: a key takes the place of the person. */
  isService?: boolean;
  title: ReactNode;
  detail?: ReactNode;
  holds?: ReactNode;
  /** What was decided, or what stands out before it is. */
  note?: ReactNode;
  /** Facts a reader compares down the list, such as when an account was last used, in a column of their own. */
  facts?: ReactNode;
  end?: ReactNode;
  isBusy?: boolean;
}) {
  return (
    <li className="oc-decision-row" aria-busy={isBusy || undefined}>
      <span className="oc-decision-mark">{person ? <PersonAvatar name={person} /> : isService ? <KeyRound aria-hidden="true" /> : <UserRound aria-hidden="true" />}</span>
      <span className="oc-decision-who">
        <span className="oc-decision-title">{title}</span>
        {detail && <span className="oc-decision-detail">{detail}</span>}
      </span>
      <span className="oc-decision-holds">{holds}</span>
      <span className="oc-decision-note">{note}</span>
      {facts !== undefined && <span className="oc-decision-facts">{facts}</span>}
      {end !== undefined && <span className="oc-decision-end">{end}</span>}
    </li>
  );
}

/** Why a record stands out, each reason in the attention ink. */
export function DecisionFlags({ reasons }: { reasons: readonly string[] }) {
  return <>{reasons.map((reason) => <span key={reason} className="oc-decision-flag">{reason}</span>)}</>;
}

/** Facts under a row's own value or in its note, each on its own quiet line; the empty ones are left out. */
export function DecisionLines({ lines }: { lines: readonly ReactNode[] }) {
  return <>{lines.map((line, index) => line && <span key={index} className="oc-decision-detail">{line}</span>)}</>;
}

/** What a row holds, with a quieter fact on the same line. */
export function DecisionValue({ detail, children }: { detail?: ReactNode; children: ReactNode }) {
  return <span>{children}{detail && <>{" "}<span className="oc-decision-aside">{detail}</span></>}</span>;
}
