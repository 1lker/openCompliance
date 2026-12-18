import { useTranslation } from "react-i18next";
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
 * (e.g. "Home · Needs attention") inside a dedicated navigation landmark while preserving a real
 * `<Link href>` for middle-click and copy-link (DESIGN.md §4.4).
 *
 * In the workspace shell it is drawn in the top row, before the workspace's name (`TopBarBack`), never above the title.
 * It is part of the quiet wayfinding line (`inner-nav.css`): a chevron and the origin's name in secondary ink,
 * never underlined, primary ink on hover, on one line with the breadcrumb (`‹ My work | Program › Controls`) on every
 * page type, as on a record page.
 */
export function ArrivalBackLink({ label, href, onNavigateBack }: ArrivalBackLinkProps) {
  const { t } = useTranslation("shell-home");
  return (
    <nav aria-label={t("shell.previous")} className="oc-arrival-back" data-oc-arrival-back>
      <Link href={href} onClick={onNavigateBack} color="inherit">
        <HStack as="span" gap={1} vAlign="center">
          <Icon icon="chevronLeft" size="sm" color="inherit" />
          <span>{label}</span>
        </HStack>
      </Link>
    </nav>
  );
}

/**
 * The way back from a view opened inside a tab (one register of a tab that lists several) to the list it was opened
 * from: the list's name after a quiet chevron, in secondary ink, above the view's heading. The tab row stays the
 * page's navigation; this is not a breadcrumb and never repeats the heading under it.
 */
export function ParentViewLink({ label, href, onNavigateBack }: ArrivalBackLinkProps) {
  const { t } = useTranslation("shell-home");
  return (
    <nav aria-label={t("shell.back", { label })} className="oc-arrival-back">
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
