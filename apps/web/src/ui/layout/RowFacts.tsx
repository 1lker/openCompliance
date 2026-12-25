import { Icon } from "@astryxdesign/core/Icon";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import type { ReactNode } from "react";
import type { OcIconName } from "../icons";
import "../icons";
import { isShutOutOwner, personFact, personName, type PersonRecord } from "../Person";
import { PersonAvatar, PlainAvatar } from "../PersonAvatar";
import { formatCount } from "../format";
import "./row-facts.css";

/**
 * A person in a list's column: initials and name on one line; the words are the ones the row's other layout shows.
 * That an owner cannot open the record has no room beside the name: it shows on hover and is read to screen readers.
 */
export function PersonCell({ person, label }: { person: PersonRecord; label: string }) {
  const name = personName(person);
  const onlyName = isShutOutOwner(person) && label === personFact(person);
  return (
    <span className="oc-person-cell">
      <PersonAvatar name={name} />
      {onlyName
        ? <span title={label}>{name}<VisuallyHidden>{label.slice(name.length)}</VisuallyHidden></span>
        : <span>{label}</span>}
    </span>
  );
}

/** How many codes a row names before it counts the rest. */
const SHOWN_CODES = 2;

/** Requirement codes in a list's column: each on its own small tag, then how many more there are. */
export function CodeTags({ codes, max = SHOWN_CODES, isWrapping = false }: {
  codes: readonly string[];
  max?: number;
  /** The tags take as many lines as they need: a record's facts, not a list's cell. */
  isWrapping?: boolean;
}) {
  const more = codes.length - max;
  return (
    <span className="oc-code-tags" data-wraps={isWrapping || undefined}>
      {codes.slice(0, max).map((code) => <span key={code} className="oc-code-tag">{code}</span>)}
      {more > 0 && <span className="oc-code-more">+{formatCount(more)}</span>}
    </span>
  );
}

/** One fact in a record's column with what belongs to it under it, each on its own line; the empty ones are left out. */
export function FactLines({ lines }: { lines: readonly ReactNode[] }) {
  return <span className="oc-fact-lines">{lines.map((line, index) => line && <span key={index}>{line}</span>)}</span>;
}

/** A person as a list row's title: initials, then the name. An account of no known person has a plain figure in their place. */
export function PersonTitle({ name, plain }: { name: string; plain?: "person" | "group" }) {
  return (
    <span className="oc-person-cell">
      {plain ? <PlainAvatar isGroup={plain === "group"} /> : <PersonAvatar name={name} />}
      <bdi>{name}</bdi>
    </span>
  );
}

/** A date that has passed, in the ink every late date has. Its words say that it is late; the colour only repeats it. */
export function LateFact({ children }: { children: ReactNode }) {
  return <span className="oc-late-fact">{children}</span>;
}

/** A row's kind as an icon on a soft neutral tile, before its title. */
export function RowTile({ icon }: { icon: OcIconName }) {
  return <span className="oc-section-tile" aria-hidden="true"><Icon icon={icon} size="sm" color="inherit" /></span>;
}
