import { workspaceHref } from "../routes/paths";

export const serverHealthHref = workspaceHref("setup-check", { section: "server-health" });

/** The heading of "Which tests count" on Settings › Workspace, which a connector's menu links to. */
export const testSelectionHeadingId = "which-tests-count";

/** Settings › Workspace, where an administrator chooses which tests count, for the workspace and per connector. */
export const testSelectionHref = `${workspaceHref("setup-check")}#${testSelectionHeadingId}`;
