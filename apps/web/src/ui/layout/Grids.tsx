import { Card } from "@astryxdesign/core/Card";
import { Grid } from "@astryxdesign/core/Grid";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

/**
 * Reflowing count tiles (LAYOUT-SPEC §1 and §3, [responsive] "Reflowing stat row"):
 * `Grid columns={{ minWidth: 240, max: 4 }} gap={3}`.
 */
export function TileGrid({
  maxColumns = 4,
  "aria-label": ariaLabel,
  children,
}: {
  maxColumns?: 2 | 3 | 4;
  "aria-label"?: string;
  children?: ReactNode;
}) {
  return (
    <Grid columns={{ minWidth: 240, max: maxColumns }} gap={3} role={ariaLabel ? "group" : undefined} aria-label={ariaLabel}>
      {children}
    </Grid>
  );
}

/** One KPI / count tile inside `TileGrid` — one of the three allowed `Card` uses (LAYOUT-SPEC Q2). */
export function Tile({ children }: { children?: ReactNode }) {
  return (
    <Card padding={4}>
      <VStack gap={1}>{children}</VStack>
    </Card>
  );
}

/** Semantic `<dl>` KPI tile inside `TileGrid` preserving `<dt>` / `<dd>` roles for screen readers and tests. */
export function MetricTile({
  icon,
  label,
  value,
  meta,
}: {
  icon?: ReactNode;
  label: string;
  value: ReactNode;
  meta?: ReactNode;
}) {
  return (
    <Card padding={4}>
      <VStack as="dl" gap={1}>
        <HStack as="dt" gap={1.5} vAlign="center">
          {icon}
          <Text type="label" color="secondary">{label}</Text>
        </HStack>
        <dd>
          <Text type="large" hasTabularNumbers>{value}</Text>
        </dd>
        {meta !== undefined && (
          <dd>
            <Text type="supporting" color="secondary" hasTabularNumbers>{meta}</Text>
          </dd>
        )}
      </VStack>
    </Card>
  );
}

/**
 * Reflowing card set for connector cards (LAYOUT-SPEC §1 and §3, [T:library:338]):
 * `Grid columns={{ minWidth: 320, max: 6 }} gap={4}`.
 */
export function CardGrid({ "aria-label": ariaLabel, children }: { "aria-label"?: string; children?: ReactNode }) {
  return (
    <Grid columns={{ minWidth: 320, max: 6 }} gap={4} role={ariaLabel ? "group" : undefined} aria-label={ariaLabel}>
      {children}
    </Grid>
  );
}

/** One connector card inside `CardGrid` — one of the three allowed `Card` uses (LAYOUT-SPEC Q2). */
export function GridCard({ children }: { children?: ReactNode }) {
  return (
    <Card padding={4}>
      <VStack gap={3}>{children}</VStack>
    </Card>
  );
}

/**
 * Hard boundary around a one-time secret (DESIGN pattern 12, LAYOUT-SPEC Q2):
 * the third and final allowed `Card` use.
 */
export function SecretCard({ children }: { children?: ReactNode }) {
  return (
    <Card padding={4}>
      <VStack gap={3}>{children}</VStack>
    </Card>
  );
}
