import { EmptyState } from "@astryxdesign/core/EmptyState";
import type { WorkspaceAccess } from "./api";
import { Page } from "./ui/layout";
import { viewLabel, views } from "./workspace-nav";
import { roleStartView } from "./workspace-session/selectors";
import { ActionLink } from "./ui/layout/ActionLink";

export default function WorkspaceNotFound({ access }: { access?: WorkspaceAccess }) {
  const start = access ? roleStartView(access) : undefined;
  const startHref = start ? views[start].href : views.overview.href;
  const startLabel = start ? viewLabel(start, access) : views.overview.label;

  return (
    <Page type="form" hideHeader>
      <EmptyState
        headingLevel={1}
        title="Page not found"
        description="Choose a screen from the navigation."
        actions={<ActionLink href={startHref} label={`Go to ${startLabel}`} />}
      />
    </Page>
  );
}
