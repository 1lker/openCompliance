import { DropdownMenu, DropdownMenuRadioGroup, DropdownMenuRadioItem } from "@astryxdesign/core/DropdownMenu";
import { Icon } from "@astryxdesign/core/Icon";
import { useIsNarrow } from "./breakpoints";

export type SortMenuOption<V extends string> = { value: V; label: string };

/**
 * A list's order (toolbar spec, "Sort"): a quiet button with the sort icon and the current order's short
 * name, so the order reads without hovering, opening a menu of radio items. No chevron: the icon says
 * it opens. Its accessible name says that it sorts ("Sort: Due first"). Placed in `FilterBar`'s `endContent`.
 */
export function SortMenu<V extends string>({
  options,
  value,
  onChange,
}: {
  options: readonly SortMenuOption<V>[];
  value: V;
  onChange: (value: V) => void;
}) {
  const current = options.find((option) => option.value === value) ?? options[0];
  const currentLabel = current?.label ?? "";
  // Below 40rem the order sits beside the search as the sort icon alone; its name says the order.
  const narrow = useIsNarrow();
  return (
    <DropdownMenu
      button={{
        label: currentLabel,
        "aria-label": `Sort: ${currentLabel}`,
        variant: "ghost",
        icon: <Icon icon="arrowsUpDown" size="sm" />,
        isIconOnly: narrow,
        tooltip: narrow ? `Sort: ${currentLabel}` : undefined,
      }}
      alignment="end"
      hasChevron={false}
    >
      <DropdownMenuRadioGroup
        label="Sort"
        value={value}
        onChange={(next) => {
          const chosen = options.find((option) => option.value === next);
          if (chosen) onChange(chosen.value);
        }}
      >
        {options.map((option) => (
          <DropdownMenuRadioItem key={option.value} value={option.value} label={option.label} />
        ))}
      </DropdownMenuRadioGroup>
    </DropdownMenu>
  );
}
