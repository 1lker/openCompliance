import { UserRound, UsersRound } from "lucide-react";
import "./person-avatar.css";

/** How many tints `person-avatar.css` draws. */
const TINTS = 6;
/** A small odd multiplier that spreads neighbouring names over the tints. */
const HASH_STEP = 31;
/** The most letters the circle holds. */
const INITIALS = 2;

/** One name always takes the same tint, on every screen and for every reader. */
export function tintOf(name: string): number {
  let hash = 0;
  for (const letter of name) hash = (hash * HASH_STEP + (letter.codePointAt(0) ?? 0)) % Number.MAX_SAFE_INTEGER;
  return hash % TINTS;
}

/** First and last name's first letters; a single name gives its first two, so no circle holds a lone "I". */
export function initialsOf(name: string): string {
  const words = name.trim().split(/\s+/);
  const letters = words.length > 1 ? [words[0]!, words[words.length - 1]!].map((word) => [...word][0]) : [...(words[0] ?? "")].slice(0, INITIALS);
  return letters.join("").toUpperCase();
}

/** The same circle for an account that is no known person's: a group of people, or somebody whose name nobody gave. */
export function PlainAvatar({ isGroup = false }: { isGroup?: boolean }) {
  return <span className="oc-avatar" aria-hidden="true">{isGroup ? <UsersRound /> : <UserRound />}</span>;
}

/**
 * A person's initials on a tint of their own, so the same person is recognised down a list. Always beside their name.
 * The letters are drawn by the stylesheet, so a link or a copied row holds the name alone.
 */
export function PersonAvatar({ name }: { name?: string }) {
  return (
    <span className="oc-avatar" data-tint={name ? tintOf(name) : undefined} data-initials={name ? initialsOf(name) : undefined} aria-hidden="true" />
  );
}
