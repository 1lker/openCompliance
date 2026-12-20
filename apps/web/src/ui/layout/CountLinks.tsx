import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import type { MouseEvent, ReactNode } from "react";
import { formatCount } from "../format";
import "./page.css";

export type CountLinkItem = {
  id: string;
  /** What is counted, such as a result's `CheckResultBadge`. */
  label: ReactNode;
  count: number;
  /** The list filtered to what was counted; a zero count links nowhere unless these counts are filters. */
  href: string;
  /** The list already shows exactly what this count counts. */
  isCurrent?: boolean;
  onClick?: (event: MouseEvent<HTMLAnchorElement | HTMLButtonElement>) => void;
};

/**
 * The counts above a list (DESIGN.md section 3, question 5): one line of counts, each its label and a tabular number,
 * and each above zero a link to the list filtered to what it counts. Counts are spaced apart, never joined by "·", so a
 * narrow screen wraps between counts and never inside one. No tile and no frame.
 */
export function CountLinks({ "aria-label": ariaLabel, items, asFilters = false }: { "aria-label": string; items: readonly CountLinkItem[]; asFilters?: boolean }) {
  return (
    <HStack as="ul" role="list" gap={asFilters ? 1 : 4} wrap="wrap" vAlign="center" aria-label={ariaLabel} className="oc-count-links" data-filters={asFilters || undefined}>
      {items.map((item) => {
        const content = (
          <HStack as="span" gap={1.5} vAlign="center" wrap="nowrap">
            {item.label}
            <Text hasTabularNumbers color={item.count === 0 ? "secondary" : "primary"}>{formatCount(item.count)}</Text>
          </HStack>
        );
        return (
          <li key={item.id} role="listitem">
            {item.count > 0 || asFilters ? (
              <Link
                href={item.href}
                color="inherit"
                aria-current={item.isCurrent ? "true" : undefined}
                onClick={item.onClick}
              >
                {content}
              </Link>
            ) : content}
          </li>
        );
      })}
    </HStack>
  );
}
