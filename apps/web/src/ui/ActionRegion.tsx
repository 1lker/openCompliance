import type { ReactNode } from "react";
import { Region } from "./Region";

/**
 * Legacy compatibility shim while screens migrate onto `Region` directly (LAYOUT-SPEC §3).
 * Deleted once every caller moves to `Region`.
 */
export function ActionRegion(props: {
  title: string;
  meta?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  menu?: ReactNode;
  children?: ReactNode;
}) {
  return <Region {...props} />;
}
