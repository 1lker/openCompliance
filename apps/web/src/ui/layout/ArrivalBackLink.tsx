import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import type { MouseEvent } from "react";
import "./inner-nav.css";

export type ArrivalBackLinkProps = {
  label: string;
  href: string;
  /** Leave out when the shell's own same-origin link handling should navigate. */
  onNavigateBack?: (event: MouseEvent) => void;
};

/**
 * Cross-area arrival back link ("Why am I here", IAN-601): names the origin the user came from
 * (e.g. "Home · Needs attention") inside a dedicated navigation landmark while preserving a real
 * `<Link href>` for middle-click and copy-link (DESIGN.md §4.4).
 */
export function ArrivalBackLink({ label, href, onNavigateBack }: ArrivalBackLinkProps) {
  return (
    <nav aria-label="Back to previous location" className="oc-arrival-back" data-oc-arrival-back>
      <Link href={href} onClick={onNavigateBack} hasUnderline>
        <HStack as="span" gap={1} vAlign="center">
          <Icon icon="chevronLeft" size="sm" color="inherit" />
          <span>{label}</span>
        </HStack>
      </Link>
    </nav>
  );
}
