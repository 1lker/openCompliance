import { FormLayout } from "@astryxdesign/core/FormLayout";
import type { ReactNode } from "react";
import { Region } from "../Region";

export type SettingsGroupProps = {
  title: string;
  headingId?: string;
  description?: ReactNode;
  /** The description is a state or a caution the reader must see: it stays under the heading (see `Region`). */
  isDescriptionShown?: boolean;
  meta?: ReactNode;
  actions?: ReactNode;
  /** When true, wraps children in `FormLayout` so form fields own their spacing ([spacing]). */
  asForm?: boolean;
  children?: ReactNode;
};

/**
 * A group of settings (layouts.md §3): a short heading with its description and actions above, then the setting rows
 * or fields under it, in one column. The heading is the shared section heading (`Region`, D6).
 */
export function SettingsGroup({
  title,
  headingId,
  description,
  isDescriptionShown,
  meta,
  actions,
  asForm = false,
  children,
}: SettingsGroupProps) {
  return (
    <Region title={title} headingId={headingId} description={description} isDescriptionShown={isDescriptionShown} meta={meta} actions={actions}>
      {asForm ? <FormLayout>{children}</FormLayout> : children}
    </Region>
  );
}
