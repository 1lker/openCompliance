import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { Boxes, ChevronDown, CircleCheck, KeyRound, UserRound, UsersRound } from "lucide-react";
import { Children, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { DescriptionTip } from "../DescriptionTip";
import { formatCount } from "../format";
import { PersonAvatar } from "../PersonAvatar";
import { useListKeyboard } from "./useListKeyboard";
import "./decision-rows.css";

/**
 * A group of records waiting for the same kind of decision: its name, how many there are, what the grouping rests on
 * behind an (i), and the one action that decides the whole group. Rows go in as `DecisionRow`.
 */
export function DecisionGroup({ id, title, isTitleHidden = false, count, hint, note, action, preview, empty, children }: {
  /** Lets a step of the page's `OutcomePanel` go to the group. */
  id?: string;
  title: string;
  /** Where the title and count only repeat the selected tab: the title is left for screen readers, and nothing else of the head shows. */
  isTitleHidden?: boolean;
  /** Left out where the group shows one page of a longer list, whose size it does not know. */
  count?: number;
  hint?: string;
  /** What is true of the whole group, such as a fact its system never reported, so no row repeats it. */
  note?: string;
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
      {isTitleHidden ? <VisuallyHidden as="h2" id={headingId}>{title}</VisuallyHidden> : (
        <div className="oc-decision-group-head">
          <h2 id={headingId}>{title}</h2>
          {count !== undefined && <span className="oc-decision-count">{formatCount(count)}</span>}
          {hint && <DescriptionTip title={title} description={hint} />}
          {action && <span className="oc-decision-group-action">{action}</span>}
        </div>
      )}
      {note && <p className="oc-decision-group-note">{note}</p>}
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
 * A row's checkbox. It takes the place of the figure while the row is pointed at, or while any row is selected. A
 * selected row is decided from the bar of the selection, so its own buttons are hidden.
 */
export type DecisionSelection = {
  label: string;
  isSelected: boolean;
  /** Any row of the list is selected, so every row that can join shows its checkbox. */
  isSelecting: boolean;
  isDisabled?: boolean;
  /** `isRange` is a press with Shift held: every row from the last one pressed. */
  onToggle: (isSelected: boolean, isRange: boolean) => void;
};

/**
 * One record to decide on, read left to right: who or what it is, what it holds, and what stands out about it or came
 * of it, with the decision in the same place on every row. A row says what needs a look and one quiet fact; the rest is
 * its `details`, one press away. On a phone the parts stand under one another.
 */
export function DecisionRow({ id, person, isService = false, isGroup = false, isThing = false, title, detail, holds, note, text, details, end, choices, selection, isBusy }: {
  /** Lets the page put the focus on this row's first control once the row before it is decided and gone. */
  id?: string;
  /** The person's name behind the initials; an account whose name nobody gave shows a plain figure in the same place. */
  person?: string;
  /** An account a program uses: a key takes the place of the person. */
  isService?: boolean;
  /** A group whose members nobody named takes the place of the person. */
  isGroup?: boolean;
  /** A team, system or device, not a person: its own figure takes the place of the person. */
  isThing?: boolean;
  title: ReactNode;
  detail?: ReactNode;
  holds?: ReactNode;
  /** What was decided, or what stands out before it is, and at most one quiet fact. */
  note?: ReactNode;
  /** The reason somebody wrote for the record, whole: prose needs a line of its own under the columns. */
  text?: ReactNode;
  /** Every other fact of the record, under the row once its button is pressed. */
  details?: ReactNode;
  end?: ReactNode;
  /**
   * The buttons of `end` are answers to choose from: soft fills, so a page of rows is not a page of outlines. `last`
   * outlines the last one, where it is the likely answer; `even` leaves the choice open.
   */
  choices?: "even" | "last";
  /** Lets the record join a decision on several; left out on a row that has to be decided on its own. */
  selection?: DecisionSelection;
  isBusy?: boolean;
}) {
  const { t } = useTranslation("shell-home");
  // Here and not in the group: a group may hold other rows, which these keys do not reach.
  useListKeyboard();
  const titleId = useId();
  const detailsId = useId();
  const [isOpen, setIsOpen] = useState(false);
  return (
    <li id={id} className="oc-decision-row" aria-busy={isBusy || undefined} data-selected={selection?.isSelected || undefined}>
      <span className="oc-decision-mark" data-selecting={selection?.isSelecting || undefined}>
        {person ? <PersonAvatar name={person} /> : isService ? <KeyRound aria-hidden="true" />
          : isGroup ? <UsersRound aria-hidden="true" /> : isThing ? <Boxes aria-hidden="true" /> : <UserRound aria-hidden="true" />}
        {selection && (
          // The press carries Shift; a Shift-press would also select the text between the two rows.
          <span className="oc-decision-select" onMouseDown={(event) => event.shiftKey && event.preventDefault()}>
            <CheckboxInput label={selection.label} isLabelHidden value={selection.isSelected} isDisabled={selection.isDisabled}
              onChange={(isSelected, event) => {
                const press = event.nativeEvent;
                selection.onToggle(isSelected, "shiftKey" in press && Boolean(press.shiftKey));
              }} />
          </span>
        )}
      </span>
      <span className="oc-decision-who">
        <span className="oc-decision-title" id={titleId}>{title}</span>
        {detail && <span className="oc-decision-detail">{detail}</span>}
      </span>
      <span className="oc-decision-holds">{holds}</span>
      <span className="oc-decision-note">{note}</span>
      {end !== undefined && <span className="oc-decision-end" data-choices={choices}>{end}</span>}
      {details !== undefined && (
        <button type="button" className="oc-decision-toggle" aria-label={t("rowDetails")} aria-describedby={titleId}
          aria-expanded={isOpen} aria-controls={isOpen ? detailsId : undefined} onClick={() => setIsOpen(!isOpen)}>
          <ChevronDown aria-hidden="true" />
        </button>
      )}
      {text && <div className="oc-decision-text">{text}</div>}
      {details !== undefined && isOpen && <div id={detailsId} className="oc-decision-details">{details}</div>}
    </li>
  );
}

/** What was carried out on a record, as the first line of its `note`: a check, the word and its day, then what proves it. */
export function DecisionDone({ children, reference }: { children: ReactNode; reference?: ReactNode }) {
  return (
    <span className="oc-decision-done">
      <CircleCheck aria-hidden="true" />
      <span>{children}</span>
      {reference && <span className="oc-decision-detail">{reference}</span>}
    </span>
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
