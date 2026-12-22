import { Icon } from "@astryxdesign/core/Icon";
import type { ReactNode } from "react";
import type { OcIconName } from "../icons";
import "../icons";
import { personName, type PersonRecord } from "../Person";
import { PersonAvatar } from "../PersonAvatar";
import { formatCount } from "../format";
import "./row-facts.css";

/** A person in a list's column: initials and name on one line; the words are the ones the row's other layout shows. */
export function PersonCell({ person, label }: { person: PersonRecord; label: string }) {
  return (
    <span className="oc-person-cell">
      <PersonAvatar name={personName(person)} />
      <span>{label}</span>
    </span>
  );
}

/** How many codes a row names before it counts the rest. */
const SHOWN_CODES = 2;

/** Requirement codes in a list's column: each on its own small tag, then how many more there are. */
export function CodeTags({ codes }: { codes: readonly string[] }) {
  const more = codes.length - SHOWN_CODES;
  return (
    <span className="oc-code-tags">
      {codes.slice(0, SHOWN_CODES).map((code) => <span key={code} className="oc-code-tag">{code}</span>)}
      {more > 0 && <span className="oc-code-more">+{formatCount(more)}</span>}
    </span>
  );
}

/** A person as a list row's title: initials, then the name. */
export function PersonTitle({ name }: { name: string }) {
  return (
    <span className="oc-person-cell">
      <PersonAvatar name={name} />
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
