import { Button, type ButtonProps } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Link, type LinkProps } from "@astryxdesign/core/Link";
import { Children, cloneElement, Fragment, isValidElement, type ReactNode } from "react";
import { useIsNarrow } from "./breakpoints";
import { ActionLink, type ActionLinkProps } from "./layout/ActionLink";
import { Actions } from "./layout/Actions";
import { InlineRow } from "./layout/InlineFacts";

function compact(node: ReactNode, row: boolean): ReactNode {
  if (isValidElement<{ children?: ReactNode }>(node) && (node.type === Fragment || node.type === Actions || node.type === InlineRow)) {
    return cloneElement(node, {}, Children.map(node.props.children, child => compact(child, row)));
  }
  if (isValidElement<ActionLinkProps>(node) && node.type === ActionLink) {
    return cloneElement(node, { isIconOnly: true, isRowAction: row });
  }
  if (isValidElement<LinkProps>(node) && node.type === Link && typeof node.props.children === "string") {
    const name = node.props["aria-label"] ?? node.props.children;
    return cloneElement(node, { "aria-label": name, tooltip: node.props.tooltip ?? name },
      <Icon icon={node.props.download ? "oc:download" : "oc:goTo"} />);
  }
  if (isValidElement<ButtonProps>(node) && node.type === Button) {
    const props = node.props;
    if (props.isIconOnly || !props.label || props.endContent) return node;
    const name = props["aria-label"] ?? props.label;
    const expanded = props["aria-expanded"];
    const icon = expanded !== undefined
      ? expanded ? "chevronDown" : "chevronRight"
      : props["data-create-action"] === "true" ? "oc:add" : "oc:goTo";
    return cloneElement(node, {
      label: name,
      variant: row && props.variant === "ghost" ? "secondary" : props.variant,
      isIconOnly: true,
      icon: props.icon ?? <Icon icon={icon} />,
      tooltip: props.tooltip ?? name,
    });
  }
  return node;
}

/** Only compact known controls. An action slot may also hold a status, selector or menu. */
export function CompactActions({ children, row = false }: { children: ReactNode; row?: boolean }) {
  const narrow = useIsNarrow();
  return narrow ? Children.map(children, child => compact(child, row)) : children;
}
