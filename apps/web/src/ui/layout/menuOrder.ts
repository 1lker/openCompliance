import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";

const isDivider = (option: DropdownMenuOption | undefined) => option !== undefined && "type" in option && option.type === "divider";
const isDestructive = (option: DropdownMenuOption) => !("type" in option) && option.variant === "destructive";

/**
 * A menu's destructive items (`variant: "destructive"`: Delete, Retire, Revoke) go last, after one divider, as in
 * Linear's and GitHub's row menus, so the item a stray click must not reach sits apart from the everyday ones. The
 * other items keep their order; a divider left at either end or doubled by the move is dropped. Items inside a
 * section stay where the section puts them.
 */
export function withDestructiveLast(items: DropdownMenuOption[]): DropdownMenuOption[] {
  const destructive = items.filter(isDestructive);
  if (destructive.length === 0) return items;
  const rest: DropdownMenuOption[] = [];
  for (const option of items) {
    if (isDestructive(option)) continue;
    if (isDivider(option) && (rest.length === 0 || isDivider(rest.at(-1)))) continue;
    rest.push(option);
  }
  while (isDivider(rest.at(-1))) rest.pop();
  return rest.length > 0 ? [...rest, { type: "divider" }, ...destructive] : destructive;
}
