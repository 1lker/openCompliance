import { Link } from "@astryxdesign/core/Link";
import type { ComponentProps } from "react";
import "../ui.css";

export type TextLinkProps = Omit<ComponentProps<typeof Link>, "hasUnderline" | "className" | "xstyle" | "weight">;

/**
 * A link inside a sentence or a fact (DESIGN.md §4.4): no underline at rest. It reads as a link by its
 * semibold weight (a cue that is not colour, WCAG 1.4.1) and shows an underline on hover and keyboard focus.
 * A link that stands on its own as a step is an `ActionLink`, and a row title is a plain `Link`.
 */
export function TextLink(props: TextLinkProps) {
  return <Link {...props} weight="semibold" className="oc-text-link" />;
}
