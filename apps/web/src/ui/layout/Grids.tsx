import { Card } from "@astryxdesign/core/Card";
import { Grid } from "@astryxdesign/core/Grid";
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

/**
 * Hard boundary around a one-time secret (DESIGN pattern 12, LAYOUT-SPEC Q2).
 */
export function SecretCard({ children }: { children?: ReactNode }) {
  return (
    <Card padding={4}>
      <VStack gap={3}>{children}</VStack>
    </Card>
  );
}
