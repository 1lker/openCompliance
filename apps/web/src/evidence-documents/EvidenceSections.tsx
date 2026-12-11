import { Button } from "@astryxdesign/core/Button";
import { hrefForViewSearch } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { AreaNav, type AreaNavItem } from "../ui/layout";
import { views } from "../workspace-nav";
import { requestsSearch } from "../evidence-register/route";
import { reachesSection } from "../workspace-session/capabilities";
import { documentsSearch } from "./route";
import { requestDocumentUpload, useDocumentUploadAvailable } from "./uploadRequests";

/**
 * Area links between check results, private documents and the evidence requests inside Evidence.
 * The Requests link shows only to a member whose capabilities reach the register's read.
 */
export function EvidenceSections({
  current,
  hasDivider = true,
}: {
  current: "checks" | "documents" | "requests";
  hasDivider?: boolean;
}) {
  const { access } = useWorkspaceRoute();
  const items: AreaNavItem[] = [
    { id: "checks", label: "Checks", href: views.evidence.href },
    { id: "documents", label: "Documents", href: hrefForViewSearch(documentsSearch) },
  ];
  if (access && reachesSection(access, "evidenceRegister")) {
    items.push({ id: "requests", label: "Requests", href: hrefForViewSearch(requestsSearch) });
  }
  return (
    <AreaNav
      label="Evidence sections"
      currentId={current}
      hasDivider={hasDivider}
      items={items}
    />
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
