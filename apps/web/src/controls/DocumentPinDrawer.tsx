import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { listDocuments, loadDocument, type DocumentVersion, type EvidenceDocument } from "../evidence-documents/transport";
import { formatDate } from "../ui/format";
import type { PinChoice } from "./documentPinsTransport";
import { isControlDate } from "./transport";

/** Pins one exact document version to a control, with the date the evidence is about. */
export function DocumentPinDrawer({ isOpen, busy, error, onPin, onClose }: {
  isOpen: boolean;
  busy: boolean;
  error: string;
  onPin: (choice: PinChoice) => void;
  onClose: () => void;
}) {
  const [documents, setDocuments] = useState<EvidenceDocument[]>();
  const [versions, setVersions] = useState<DocumentVersion[]>();
  const [documentId, setDocumentId] = useState<string>();
  const [version, setVersion] = useState<number>();
  const [evidenceOn, setEvidenceOn] = useState<ISODateString>();
  const [loadError, setLoadError] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const reading = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setDocumentId(undefined);
    setVersion(undefined);
    setVersions(undefined);
    setEvidenceOn(undefined);
    setSubmitted(false);
    setLoadError("");
    reading.current?.abort();
    const controller = new AbortController();
    reading.current = controller;
    listDocuments({ search: "", classification: null }, null, controller.signal).then(
      (page) => { if (!controller.signal.aborted) setDocuments(page.documents); },
      () => { if (!controller.signal.aborted) setLoadError("Could not load documents."); },
    );
    return () => controller.abort();
  }, [isOpen]);

  function chooseDocument(id: string) {
    setDocumentId(id);
    setVersion(undefined);
    setVersions(undefined);
    reading.current?.abort();
    const controller = new AbortController();
    reading.current = controller;
    loadDocument(id, null, controller.signal).then(
      (detail) => {
        if (controller.signal.aborted) return;
        setVersions(detail.versions);
        setVersion(detail.versions[0]?.version);
      },
      () => { if (!controller.signal.aborted) setLoadError("Could not load the document's versions."); },
    );
  }

  const missing = !documentId
    ? "Choose a document."
    : !version
      ? "Choose a version."
      : !evidenceOn || !isControlDate(evidenceOn)
        ? "Enter the evidence date."
        : null;

  function submit() {
    setSubmitted(true);
    if (busy || missing || !documentId || !version || !evidenceOn) return;
    onPin({ documentId, version, evidenceOn });
  }

  return (
    <Drawer
      isOpen={isOpen}
      onOpenChange={(open) => { if (!open && !busy) onClose(); }}
      label="Pin document"
      purpose="form"
      width={480}
      experimental={{ isFullWidthOnMobile: true }}
    >
      <Layout
        header={(
          <DrawerHeader
            title="Pin document"
            subtitle="The control keeps this exact version, even after newer ones are uploaded."
            onOpenChange={(open) => { if (!open && !busy) onClose(); }}
          />
        )}
        content={(
          <LayoutContent>
            <form id="document-pin-form" noValidate onSubmit={(event) => { event.preventDefault(); submit(); }}>
              <FormLayout defaultOptionality="required">
                {(error || loadError) && <Banner status="error" role="alert" title={error || loadError} />}
                <Selector
                  label="Document"
                  placeholder={documents ? "Choose a document" : "Loading documents"}
                  value={documentId ?? ""}
                  onChange={(value) => { if (value) chooseDocument(value); }}
                  options={(documents ?? []).map((document) => ({ value: document.id, label: document.title }))}
                  status={submitted && !documentId ? { type: "error", message: "Choose a document." } : undefined}
                  isDisabled={busy || !documents}
                />
                <Selector
                  label="Version"
                  value={version === undefined ? "" : String(version)}
                  onChange={(value) => { if (value) setVersion(Number(value)); }}
                  options={(versions ?? []).map((item) => ({
                    value: String(item.version),
                    label: `Version ${item.version}, uploaded ${formatDate(item.uploadedAt)}`,
                  }))}
                  isDisabled={busy || !versions}
                />
                <DateInput
                  label="Evidence date"
                  description="The date or period end this document is evidence for."
                  presentation="native"
                  value={evidenceOn}
                  onChange={setEvidenceOn}
                  status={submitted && (!evidenceOn || !isControlDate(evidenceOn))
                    ? { type: "error", message: "Enter the evidence date." } : undefined}
                  isDisabled={busy}
                />
              </FormLayout>
            </form>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
              {submitted && missing && <Text type="supporting" color="secondary">{missing}</Text>}
              <Button label="Cancel" variant="secondary" onClick={onClose} isDisabled={busy} />
              <Button label="Pin version" variant="primary" onClick={submit} isLoading={busy} />
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
