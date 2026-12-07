import { Button } from "@astryxdesign/core/Button";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { hrefForViewSearch } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { views } from "../workspace-nav";
import { requestsSearch } from "../evidence-register/route";
import { reachesSection } from "../workspace-session/capabilities";
import { documentsSearch } from "./route";
import { requestDocumentUpload, useDocumentUploadAvailable } from "./uploadRequests";

/**
 * Tabs between check results, private documents and the evidence requests inside Evidence. The Requests tab shows only to a
 * member whose capabilities reach the register's read.
 */
export function EvidenceSections({
  current,
  hasDivider = true,
}: {
  current: "checks" | "documents" | "requests";
  hasDivider?: boolean;
}) {
  const { access } = useWorkspaceRoute();
  return (
    <TabList value={current} onChange={() => undefined} hasDivider={hasDivider}>
      <Tab value="checks" label="Checks" href={views.evidence.href} />
      <Tab value="documents" label="Documents" href={hrefForViewSearch(documentsSearch)} />
      {access && reachesSection(access, "evidenceRegister") && (
        <Tab value="requests" label="Requests" href={hrefForViewSearch(requestsSearch)} />
      )}
    </TabList>
  );
}

/**
 * Opens the upload drawer: the documents view's primary action (DESIGN.md 4.6). The checks section has no upload
 * action. It is not drawn once the documents view has found that storage is not set up, or while a document link
 * reads as unavailable.
 */
export function UploadDocumentAction() {
  if (!useDocumentUploadAvailable()) return null;
  return <Button label="Upload document" variant="primary" onClick={requestDocumentUpload} />;
}
