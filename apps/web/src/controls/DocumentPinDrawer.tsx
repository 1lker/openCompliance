import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Selector } from "@astryxdesign/core/Selector";
import { SizeProvider, type ElementSize } from "@astryxdesign/core/SizeContext";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { listDocuments, loadDocument, type DocumentVersion, type EvidenceDocument } from "../evidence-documents/transport";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import type { PinChoice } from "./documentPinsTransport";
import { isControlDate } from "./transport";

/** One exact document version, as chosen without an evidence date. */
export interface DocumentVersionChoice {
  documentId: string;
  version: number;
  title: string;
}

type DocumentPinDrawerProps = {
  isOpen: boolean;
  busy: boolean;
  error: string;
  onClose: () => void;
  label?: string;
  subtitle?: string;
  submitLabel?: string;
  /** Element size for the controls inside the drawer; overlays do not inherit it from the page. */
  size?: ElementSize;
} & (
  | { evidenceDate?: true; onPin: (choice: PinChoice) => void }
  | { evidenceDate: false; onPin: (choice: DocumentVersionChoice) => void }
);

/**
 * Chooses one exact document version, with paged documents and paged versions. By default it pins
 * the version to a control with the date the evidence is about; with `evidenceDate={false}` it
 * only returns the chosen version, for records that point at a version without a date of their own.
 */
export function DocumentPinDrawer(props: DocumentPinDrawerProps) {
  const {
    isOpen, busy, error, onClose,
    label = "Pin document",
    subtitle = "The control keeps this exact version, even after newer ones are uploaded.",
    submitLabel = "Pin version",
    size,
  } = props;
  const withDate = props.evidenceDate !== false;
  const [search, setSearch] = useState("");
  const [documents, setDocuments] = useState<EvidenceDocument[]>();
  const [olderDocuments, setOlderDocuments] = useState<string | null>(null);
  const [loadingDocuments, setLoadingDocuments] = useState(false);
  const [chosen, setChosen] = useState<EvidenceDocument>();
  const [versions, setVersions] = useState<DocumentVersion[]>();
  const [olderVersions, setOlderVersions] = useState<string | null>(null);
  const [loadingVersions, setLoadingVersions] = useState(false);
  const [version, setVersion] = useState<number>();
  const [evidenceOn, setEvidenceOn] = useState<ISODateString>();
  const [loadError, setLoadError] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const documentsRead = useRef<AbortController | null>(null);
  const versionsRead = useRef<AbortController | null>(null);
  const documentId = chosen?.id;

  useEffect(() => {
    if (!isOpen) return;
    setSearch("");
    setChosen(undefined);
    setVersion(undefined);
    setVersions(undefined);
    setOlderVersions(null);
    setEvidenceOn(undefined);
    setSubmitted(false);
    setLoadError("");
    versionsRead.current?.abort();
  }, [isOpen]);

  function readDocuments(term: string, before: string | null) {
    documentsRead.current?.abort();
    const controller = new AbortController();
    documentsRead.current = controller;
    setLoadingDocuments(true);
    setLoadError("");
    listDocuments({ search: term, classification: null }, before, controller.signal).then(
      (page) => {
        if (controller.signal.aborted) return;
        setDocuments((current) => before && current
          ? [...current, ...page.documents.filter((item) => !current.some(({ id }) => id === item.id))]
          : page.documents);
        setOlderDocuments(page.nextBefore);
      },
      () => { if (!controller.signal.aborted) setLoadError("Could not load documents."); },
    ).finally(() => { if (!controller.signal.aborted) setLoadingDocuments(false); });
    return controller;
  }

  useEffect(() => {
    if (!isOpen) return;
    setDocuments(undefined);
    const controller = readDocuments(search, null);
    return () => controller.abort();
  }, [isOpen, search]);

  useEffect(() => () => versionsRead.current?.abort(), []);

  function readVersions(id: string, before: string | null) {
    versionsRead.current?.abort();
    const controller = new AbortController();
    versionsRead.current = controller;
    setLoadingVersions(true);
    setLoadError("");
    loadDocument(id, before, controller.signal).then(
      (detail) => {
        if (controller.signal.aborted) return;
        setVersions((current) => before && current ? [...current, ...detail.versions] : detail.versions);
        setOlderVersions(detail.nextBefore);
        if (!before) setVersion(detail.versions[0]?.version);
      },
      () => { if (!controller.signal.aborted) setLoadError("Could not load the document's versions."); },
    ).finally(() => { if (!controller.signal.aborted) setLoadingVersions(false); });
  }

  function chooseDocument(id: string) {
    const next = documents?.find((item) => item.id === id);
    if (!next) return;
    setChosen(next);
    setVersion(undefined);
    setVersions(undefined);
    setOlderVersions(null);
    readVersions(id, null);
  }

  const documentOptions = [
    ...(chosen && !documents?.some(({ id }) => id === chosen.id) ? [chosen] : []),
    ...(documents ?? []),
  ].map((document) => ({ value: document.id, label: document.title }));

  const dateMissing = withDate && (!evidenceOn || !isControlDate(evidenceOn));
  const missing = !documentId
    ? "Choose a document."
    : !version
      ? "Choose a version."
      : dateMissing
        ? "Enter the evidence date."
        : null;

  function submit() {
    setSubmitted(true);
    if (busy || missing || !documentId || !version || !chosen) return;
    if (props.evidenceDate === false) props.onPin({ documentId, version, title: chosen.title });
    else if (evidenceOn) props.onPin({ documentId, version, evidenceOn });
  }

  return (
    <Drawer
      isOpen={isOpen}
      onOpenChange={(open) => { if (!open && !busy) onClose(); }}
      label={label}
      purpose="form"
      width={480}
      experimental={{ isFullWidthOnMobile: true }}
    >
      <SizeProvider value={size ?? null}>
        <Layout
          header={(
            <DrawerHeader
              title={label}
              subtitle={subtitle}
              onOpenChange={(open) => { if (!open && !busy) onClose(); }}
            />
          )}
          content={(
            <LayoutContent>
              <form id="document-pin-form" noValidate onSubmit={(event) => { event.preventDefault(); submit(); }}>
                <FormLayout defaultOptionality="required">
                  {(error || loadError) && <Banner status="error" role="alert" title={error || loadError} />}
                  <TextInput
                    label="Search documents"
                    type="search"
                    value={search}
                    onChange={setSearch}
                    isOptional
                    isDisabled={busy}
                  />
                  <Selector
                    label="Document"
                    placeholder={!documents ? "Loading documents" : documents.length === 0 ? "No documents match" : "Choose a document"}
                    value={documentId ?? ""}
                    onChange={(value) => { if (value) chooseDocument(value); }}
                    options={documentOptions}
                    status={submitted && !documentId ? { type: "error", message: "Choose a document." } : undefined}
                    isDisabled={busy || documentOptions.length === 0}
                  />
                  {olderDocuments && (
                    <HStack>
                      <Button label="Load more documents" variant="secondary" isDisabled={busy}
                        isLoading={loadingDocuments} onClick={() => readDocuments(search, olderDocuments)} />
                    </HStack>
                  )}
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
                  {documentId && olderVersions && (
                    <HStack>
                      <Button label="Load older versions" variant="secondary" isDisabled={busy}
                        isLoading={loadingVersions} onClick={() => readVersions(documentId, olderVersions)} />
                    </HStack>
                  )}
                  {withDate && (
                    <DateField
                      label="Evidence date"
                      description="The date or period end this document is evidence for."
                      value={evidenceOn}
                      onChange={setEvidenceOn}
                      status={submitted && dateMissing
                        ? { type: "error", message: "Enter the evidence date." } : undefined}
                      isDisabled={busy}
                    />
                  )}
                </FormLayout>
              </form>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                {submitted && missing && <Text type="supporting" color="secondary">{missing}</Text>}
                <Button label="Cancel" variant="secondary" onClick={onClose} isDisabled={busy} />
                <Button label={submitLabel} variant="primary" onClick={submit} isLoading={busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </SizeProvider>
    </Drawer>
  );
}
