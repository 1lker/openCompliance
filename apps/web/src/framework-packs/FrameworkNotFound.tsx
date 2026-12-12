import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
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
        title="Framework"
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
          actions={<Button label="All frameworks" variant="secondary" href={workspaceHref("frameworks")} />}
        />
      </Page>
    </PageHostProvider>
  );
}
