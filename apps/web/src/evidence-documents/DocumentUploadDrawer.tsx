import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FileInput } from "@astryxdesign/core/FileInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import {
  acceptedFiles,
  classificationLabels,
  declaredContentType,
  DocumentApiError,
  formatBytes,
  uploadDocument,
  type Classification,
  type DocumentLimits,
} from "./transport";

const typeNames: Record<string, string> = {
  "application/pdf": "PDF",
  "image/png": "PNG",
  "image/jpeg": "JPEG",
  "text/plain": "plain text",
  "text/csv": "CSV",
};

/** What each upload refusal means, by the server's reason code. */
export const uploadFailureMessages: Record<string, string> = {
  document_type_not_allowed: "This file type is not accepted.",
  document_too_large: "This file is larger than the upload limit.",
  document_hash_mismatch: "The file changed while uploading. Choose it again.",
  document_empty: "This file is empty.",
  document_storage_unavailable: "Private document storage is not configured for this workspace.",
  document_access_denied: "Your role cannot upload documents.",
};

export type UploadTarget = { kind: "new" } | { kind: "version"; documentId: string; title: string };

export function allowedTypesText(limits: DocumentLimits): string {
  return limits.contentTypes.map((type) => typeNames[type] ?? type).join(", ");
}

function titleFromFile(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(0, dot) : name;
}

export function DocumentUploadDrawer({ access, limits, target, onClose, onUploaded, onAccessChange }: {
  access: WorkspaceAccess;
  /** Known once the document list has loaded; the server checks size and type either way. */
  limits: DocumentLimits | null;
  target: UploadTarget | null;
  onClose: () => void;
  onUploaded: (documentId: string, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [classification, setClassification] = useState<Classification>("internal");
  const [ownerMemberId, setOwnerMemberId] = useState(access.memberId);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);
  const isOpen = target !== null;

  useEffect(() => {
    if (!isOpen) return;
    setFile(null);
    setTitle("");
    setClassification("internal");
    setOwnerMemberId(access.memberId);
    setSubmitted(false);
    setError(null);
  }, [isOpen, access.memberId]);

  useEffect(() => () => controller.current?.abort(), []);

  const fileProblem = file === null
    ? "Choose a file to upload."
    : file.size === 0
      ? "This file is empty."
      : limits !== null && file.size > limits.maxBytes
        ? `This file is ${formatBytes(file.size)}; the limit is ${formatBytes(limits.maxBytes)}.`
        : limits !== null && !limits.contentTypes.includes(declaredContentType(file))
          ? `Upload ${allowedTypesText(limits)}.`
          : null;
  const titleProblem = target?.kind === "new" && !title.trim() ? "Enter a document title." : null;
  const missing = fileProblem ?? titleProblem;
  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([
    target,
    file && [file.name, file.size, file.type, file.lastModified],
    title.trim(),
    classification,
    ownerMemberId,
  ]));

  async function submit() {
    setSubmitted(true);
    if (!target || missing || !file) return;
    setBusy(true);
    setError(null);
    controller.current?.abort();
    controller.current = new AbortController();
    try {
      const result = await uploadDocument(access, file, target.kind === "new"
        ? { kind: "new", input: { title: title.trim(), classification, ownerMemberId } }
        : { kind: "version", documentId: target.documentId }, getRequestId("document"), controller.current.signal);
      rotateRequestId();
      onUploaded(result.document.id, target.kind === "new"
        ? `${result.document.title} uploaded.`
        : `Version ${result.version.version} of ${result.document.title} uploaded.`);
    } catch (failure) {
      if (failure instanceof DocumentApiError && failure.status === 401) {
        onAccessChange(failure);
        return;
      }
      const reason = failure instanceof DocumentApiError ? failure.reason : undefined;
      setError((reason && uploadFailureMessages[reason]) ?? "The document could not be uploaded. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const heading = target?.kind === "version" ? "Upload new version" : "Upload document";
  return (
    <Drawer
      isOpen={isOpen}
      onOpenChange={(open) => { if (!open && !busy) onClose(); }}
      label={heading}
      purpose="form"
      width={480}
      experimental={{ isFullWidthOnMobile: true }}
    >
      <Layout
        header={(
          <DrawerHeader
            title={heading}
            subtitle={target?.kind === "version" ? target.title : "Stored privately with its SHA-256 hash."}
            onOpenChange={(open) => { if (!open && !busy) onClose(); }}
          />
        )}
        content={(
          <LayoutContent>
            <form id="document-upload-form" noValidate onSubmit={(event) => { event.preventDefault(); void submit(); }}>
              <FormLayout defaultOptionality="required">
                {error && <Banner status="error" role="alert" title={error} />}
                <FileInput
                  label="File"
                  value={file}
                  onChange={(next) => {
                    const chosen = Array.isArray(next) ? next[0] ?? null : next;
                    setFile(chosen);
                    if (chosen && target?.kind === "new" && !title.trim()) setTitle(titleFromFile(chosen.name));
                  }}
                  accept={limits ? acceptedFiles(limits) : undefined}
                  description={limits ? `${allowedTypesText(limits)}, up to ${formatBytes(limits.maxBytes)}.` : undefined}
                  status={submitted && fileProblem ? { type: "error", message: fileProblem } : undefined}
                  isDisabled={busy}
                />
                {target?.kind === "new" && (
                  <>
                    <TextInput
                      label="Title"
                      value={title}
                      onChange={setTitle}
                      status={submitted && titleProblem ? { type: "error", message: titleProblem } : undefined}
                      isDisabled={busy}
                    />
                    <Selector
                      label="Classification"
                      value={classification}
                      onChange={(value) => { if (value) setClassification(value as Classification); }}
                      options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({
                        value,
                        label: classificationLabels[value],
                      }))}
                      isDisabled={busy}
                    />
                    <AssignmentMemberSelector
                      access={access}
                      role="operator"
                      label="Owner"
                      value={ownerMemberId}
                      onChange={setOwnerMemberId}
                      onAuthFailure={onAccessChange}
                      isDisabled={busy}
                      width="100%"
                    />
                  </>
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
              <Button label="Upload" variant="primary" onClick={() => void submit()} isLoading={busy} />
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
