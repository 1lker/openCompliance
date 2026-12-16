import { connectorText } from "./connectorText";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { serverHealthHref } from "../settings/links";

/** Shared navigation links shown in every connection page's header overflow menu. */
export const connectionHeaderLinks: MoreMenuProps["items"] = [
  { get label() { return connectorText("connectors.openWorkspaceSettings"); }, href: serverHealthHref },
];
