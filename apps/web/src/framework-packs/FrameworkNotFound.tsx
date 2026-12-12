import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { workspaceHref } from "../routes/paths";
import { Page } from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";

const FRAMEWORKS_BASE_BREADCRUMBS = [
  { label: "Program" },
  { label: "Frameworks", href: workspaceHref("frameworks") },
];

/** Consistent not-found view for malformed or unknown framework pack URLs. */
export function FrameworkNotFound() {
  return (
    <PageHostProvider areaBreadcrumbs={FRAMEWORKS_BASE_BREADCRUMBS}>
      <Page
        type="record"
        title="Framework unavailable"
        breadcrumbs={(
          <Breadcrumbs label="Framework navigation">
            <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
            <BreadcrumbItem isCurrent>Framework unavailable</BreadcrumbItem>
          </Breadcrumbs>
        )}
      >
        <EmptyState
          title="Framework unavailable"
          headingLevel={2}
          description="This framework is not available in the current workspace."
          actions={<Link href={workspaceHref("frameworks")} hasUnderline>All frameworks</Link>}
        />
      </Page>
    </PageHostProvider>
  );
}
