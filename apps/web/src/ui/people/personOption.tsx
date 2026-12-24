import type { ReactNode } from "react";
import { PersonAvatar } from "../PersonAvatar";

/** `icon` is left out where the option names no person, such as `Selected owner` for one the list doesn't know. */
export type PersonOption = { value: string; label: string; icon?: ReactNode };

/** A person as an option of a list's `Owner` filter: their initials before the name, as in the rows the filter narrows. */
export function personOption(value: string, name: string): PersonOption {
  return { value, label: name, icon: <PersonAvatar name={name} /> };
}
