import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { workspaceHref } from "../routes/paths";
import { useRecordTitle } from "../ui/documentTitle";
import { Page } from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { RecordNotFound } from "../ui/states";

const FRAMEWORKS_BASE_BREADCRUMBS = [
  { label: "Program" },
  { label: "Frameworks", href: workspaceHref("frameworks") },
];

/** The not-found page for a malformed or unknown framework pack URL. */
export function FrameworkNotFound() {
  useRecordTitle("Framework not found");
  return (
    <PageHostProvider areaBreadcrumbs={FRAMEWORKS_BASE_BREADCRUMBS}>
      <Page
        type="record"
        title="Framework"
        breadcrumbs={(
          <Breadcrumbs label="Framework navigation">
            <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
            <BreadcrumbItem isCurrent>Framework</BreadcrumbItem>
          </Breadcrumbs>
        )}
      >
        <RecordNotFound title="Framework not found" back={{ href: workspaceHref("frameworks"), label: "Back to frameworks" }} />
      </Page>
    </PageHostProvider>
  );
}
