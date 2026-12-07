import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Text, type TextProps } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { MouseEvent, ReactNode, Ref } from "react";
import "../ui.css";

/** Monospace text at its line's type step with no chip (DESIGN 4.2: account IDs, permission actions, repo names). */
export function MachineText({
  type,
  color,
  as,
  children,
}: {
  type?: Exclude<TextProps["type"], "body">;
  color?: TextProps["color"];
  as?: TextProps["as"];
  children?: ReactNode;
}) {
  return (
    <Text type={type} color={color} as={as} className="oc-machine-text">
      {children}
    </Text>
  );
}

/**
 * Vertical stack of peer blocks inside a region, tab panel, or detail pane (`VStack gap={4}`,
 * matching the region heading → content and peek block rhythm in LAYOUT-SPEC §1).
 */
export function ContentStack({
  as,
  id,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  "aria-busy": ariaBusy,
  children,
}: {
  as?: "div" | "section" | "article";
  id?: string;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "aria-busy"?: boolean;
  children?: ReactNode;
}) {
  return (
    <VStack
      as={as}
      id={id}
      gap={4}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      aria-busy={ariaBusy || undefined}
    >
      {children}
    </VStack>
  );
}

/**
 * Tight vertical stack binding closely related lines inside one item (`VStack gap={1}`, LAYOUT-SPEC §1).
 */
export function TightStack({
  as,
  "aria-label": ariaLabel,
  children,
}: {
  as?: "div" | "span" | "header";
  "aria-label"?: string;
  children?: ReactNode;
}) {
  return (
    <VStack as={as} gap={1} aria-label={ariaLabel}>
      {children}
    </VStack>
  );
}

/**
 * Full-width, start-aligned, multiline selectable trigger button inside a split-list table row
 * (e.g. CheckTable row button): wraps cleanly without clipping two-line titles.
 */
export function TableRowButton({
  label,
  selected = false,
  buttonRef,
  "aria-controls": ariaControls,
  onClick,
  children,
}: {
  label: string;
  selected?: boolean;
  buttonRef?: Ref<HTMLButtonElement>;
  "aria-controls"?: string;
  onClick: () => void;
  children?: ReactNode;
}) {
  return (
    <Button
      aria-current={selected || undefined}
      aria-controls={ariaControls}
      label={label}
      variant={selected ? "secondary" : "ghost"}
      width="100%"
      className="oc-row-trigger"
      ref={buttonRef}
      onClick={onClick}
    >
      {children}
    </Button>
  );
}

/**
 * A pair of related form fields laid out side-by-side (`FormLayout direction="horizontal"`, LAYOUT-SPEC §2).
 */
export function FormRow({ children }: { children?: ReactNode }) {
  return <FormLayout direction="horizontal">{children}</FormLayout>;
}

/**
 * One nested item under a parent entry (for example a remediation item under a review, DESIGN-GATE check 6),
 * indented by one spacing step (`--spacing-4`) inside `src/ui`.
 */
export function IndentedRow({ children }: { children?: ReactNode }) {
  return <div className="oc-indented-row">{children}</div>;
}

/**
 * Sticky bulk-selection toolbar wrapper (DESIGN pattern 10): sits inline from 640 px and sticks
 * to the bottom edge below 640 px while the register table scrolls underneath.
 */
export function SelectionToolbarFrame({
  "aria-label": ariaLabel,
  children,
}: {
  "aria-label"?: string;
  children?: ReactNode;
}) {
  return (
    <HStack
      gap={3}
      wrap="wrap"
      vAlign="center"
      justify="between"
      role="region"
      aria-label={ariaLabel}
      className="oc-selection-toolbar"
    >
      {children}
    </HStack>
  );
}

/** Colour swatch circle shown beside each accent option in the Appearance menu. */
export function AccentSwatch({ color }: { color: string }) {
  return <span className="accent-swatch" style={{ backgroundColor: color }} aria-hidden="true" />;
}

/** Click-interception root around the signed-in workspace shell (`App.tsx`). */
export function NavigationRoot({
  onClick,
  children,
}: {
  onClick?: (event: MouseEvent) => void;
  children?: ReactNode;
}) {
  return (
    <div className="workspace-app" onClick={onClick}>
      {children}
    </div>
  );
}
