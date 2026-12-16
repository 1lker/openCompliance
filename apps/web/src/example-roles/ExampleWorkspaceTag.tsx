import { i18n } from "../i18n";
import { useExampleRoster } from "./useExampleRoster";

const t = i18n.getFixedT(null, "shell-home");

/**
 * The line under the workspace's name in the navigation that marks the synthetic example workspace, as plain text and
 * never as a status; it says so when the example only reads.
 */
export default function ExampleWorkspaceTag() {
  const roles = useExampleRoster(false);
  const readOnly = roles.state.kind === "ready" && roles.state.roster.readOnly;
  return <>{readOnly ? t("shell.exampleWorkspaceReadOnly") : t("shell.exampleWorkspace")}</>;
}
