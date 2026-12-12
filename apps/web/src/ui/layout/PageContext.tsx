import { createContext, useContext, type ReactNode } from "react";
import type { MarkRef } from "../marks/manifest";

export type ShellHeaderDefaults = {
  title: string;
  /** Stable `id` for the shell-provided `<h1>` so loading skeletons and settled screens keep the same heading id. */
  headingId?: string;
  mark?: MarkRef;
  description?: string;
  actions?: ReactNode;
};

export type ShellPageContextValue = {
  /** Default header values derived by the shell from the active view. */
  header?: ShellHeaderDefaults;
  /** Shell-level notices (sign-out error, example role notice, workspace refresh banner). */
  banners?: ReactNode;
};

export const ShellPageContext = createContext<ShellPageContextValue | undefined>(undefined);

/** True while rendering inside a `Page` frame, so nested pending/error helpers do not nest a second `Page`. */
export const InsidePageContext = createContext(false);

export function useShellPageContext(): ShellPageContextValue | undefined {
  return useContext(ShellPageContext);
}

export function useIsInsidePage(): boolean {
  return useContext(InsidePageContext);
}

/** True inside a `Page` whose header (title and breadcrumbs) is drawn, so a skeleton inside it does not draw them again. */
export const PageHeaderShownContext = createContext(false);

export function useIsPageHeaderShown(): boolean {
  return useContext(PageHeaderShownContext);
}
