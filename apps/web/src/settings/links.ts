import { workspaceHref } from "../routes/paths";

export const serverHealthHref = workspaceHref("setup-check", { section: "server-health" });

/** Settings › Workspace, where an administrator chooses which tests count, for the workspace and per connector. */
export const testSelectionHref = workspaceHref("setup-check");
