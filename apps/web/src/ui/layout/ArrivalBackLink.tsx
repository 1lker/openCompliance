import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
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
 * (e.g. "Home · Needs attention") inside a dedicated navigation landmark. It is a small ghost button with a chevron,
 * never underlined text, and still a real `<a href>` for middle-click and copy-link (DESIGN.md §4.4 and §4.10). Its
 * label lines up with the page title: `.oc-arrival-back` pulls the button back by its own inline padding.
 */
export function ArrivalBackLink({ label, href, onNavigateBack }: ArrivalBackLinkProps) {
  return (
    <nav aria-label="Back to previous location" className="oc-arrival-back" data-oc-arrival-back>
      <Button
        variant="ghost"
        size="sm"
        href={href}
        onClick={onNavigateBack}
        label={label}
        icon={<Icon icon="chevronLeft" />}
      />
    </nav>
  );
}

/**
 * The way back from a view opened inside a tab (one register of a tab that lists several) to the list it was opened
 * from: the list's name after a quiet chevron, in secondary ink, above the view's heading. The tab row stays the
 * page's navigation; this is not a breadcrumb and never repeats the heading under it.
 */
export function ParentViewLink({ label, href, onNavigateBack }: ArrivalBackLinkProps) {
  return (
    <nav aria-label={"Back to " + label} className="oc-arrival-back">
      <Text type="supporting" color="secondary">
        <Link href={href} onClick={onNavigateBack} type="inherit" color="inherit">
          <HStack as="span" gap={1} vAlign="center">
            <Icon icon="chevronLeft" size="sm" color="inherit" />
            <span>{label}</span>
          </HStack>
        </Link>
      </Text>
    </nav>
  );
}
