import { Button } from "@astryxdesign/core/Button";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { views } from "../workspace-nav";
import { documentsSearch } from "./route";
import { requestDocumentUpload } from "./uploadRequests";

/** Tabs between check results and private documents inside Evidence. */
export function EvidenceSections({ current }: { current: "checks" | "documents" }) {
  return (
    <TabList value={current} onChange={() => undefined} hasDivider>
      <Tab value="checks" label="Checks" href={views.evidence.href} />
      <Tab value="documents" label="Documents" href={`/${documentsSearch}`} />
    </TabList>
  );
}

export function UploadDocumentAction() {
  return <Button label="Upload document" variant="primary" onClick={requestDocumentUpload} />;
}
