import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import type { WorkspaceAccess } from "./api";
import { Page } from "./ui/layout";
import { viewLabel, views } from "./workspace-nav";
import { roleStartView } from "./workspace-session/selectors";

export default function WorkspaceNotFound({ access }: { access?: WorkspaceAccess }) {
  const start = access ? roleStartView(access) : undefined;
  const startHref = start ? views[start].href : views.overview.href;
  const startLabel = start ? viewLabel(start, access) : views.overview.label;

  return (
    <Page type="form" hideHeader>
      <EmptyState
        headingLevel={1}
        title="Page not found"
        description={`No screen in Open Compliance answers this address. Choose a screen from the navigation, or go to ${startLabel}.`}
        actions={<Link href={startHref} hasUnderline>Go to {startLabel}</Link>}
      />
    </Page>
  );
}
