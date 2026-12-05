import { Button } from "@astryxdesign/core/Button";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { hrefForViewSearch } from "../routes/paths";
import { views } from "../workspace-nav";
import { documentsSearch } from "./route";
import { requestDocumentUpload, useDocumentStorageSetUp } from "./uploadRequests";

/** Tabs between check results and private documents inside Evidence. */
export function EvidenceSections({ current }: { current: "checks" | "documents" }) {
  return (
    <TabList value={current} onChange={() => undefined} hasDivider>
      <Tab value="checks" label="Checks" href={views.evidence.href} />
      <Tab value="documents" label="Documents" href={hrefForViewSearch(documentsSearch)} />
    </TabList>
  );
}

/**
 * Opens the upload drawer; from outside the documents view it first opens that view. It is the
 * documents view's primary action and a secondary one on the checks view, which has no primary. It is
 * not drawn once the documents view has found that storage is not set up: the view says so in its place.
 */
export function UploadDocumentAction({ onOpenDocuments }: { onOpenDocuments?: () => void }) {
  const storageSetUp = useDocumentStorageSetUp();
  if (storageSetUp === false) return null;
  return (
    <Button
      label="Upload document"
      variant={onOpenDocuments ? "secondary" : "primary"}
      onClick={() => {
        requestDocumentUpload();
        onOpenDocuments?.();
      }}
    />
  );
}
