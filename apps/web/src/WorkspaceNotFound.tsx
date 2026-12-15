import type { WorkspaceAccess } from "./api";
import { Page } from "./ui/layout";
import { FullPageState } from "./ui/states";
import { viewLabel, views } from "./workspace-nav";
import { roleStartView } from "./workspace-session/selectors";

export default function WorkspaceNotFound({ access }: { access?: WorkspaceAccess }) {
  const start = access ? roleStartView(access) : undefined;
  const startHref = start ? views[start].href : views.overview.href;
  const startLabel = start ? viewLabel(start, access) : views.overview.label;

  return (
    <Page type="form" hideHeader>
      <FullPageState kind="not-found" home={{ href: startHref, label: `Go to ${startLabel}` }} />
    </Page>
  );
}
