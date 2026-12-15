import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { serverHealthHref } from "../settings/links";

/** Shared navigation links shown in every connection page's header overflow menu. */
export const connectionHeaderLinks: MoreMenuProps["items"] = [
  { label: "Open Workspace settings", href: serverHealthHref },
];
