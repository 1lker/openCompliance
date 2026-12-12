import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { classificationLabels, type Classification, type DocumentVersion } from "../../evidence-documents/transport";
import { workspaceHref } from "../../routes/paths";
import { useServerError } from "../../ui/feedback";
import { formatDate } from "../../ui/format";
import { PageFailure } from "../../ui/layout";
import { ConfirmDialog, FormDialog } from "../../ui/overlay/Dialogs";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { reachesSection } from "../../workspace-session/capabilities";
import { trustCenterKeys } from "../queries";
import { TrustCenterScopeError } from "../transport";
import type { TrustCenterDocument } from "../types";
import {
  disclosureConfirmDescription,
  loadAllDocumentVersions,
  requiresDisclosureConfirm,
} from "./disclosureConfirm";

type PendingVersionConfirm = {
  documentTitle: string;
  classification: Classification;
  version: DocumentVersion;
};

/**
 * DESIGN.md §1.6: single-field FormDialog for switching a published Trust Center document to
 * another uploaded version of the same evidence document in place, with non-public disclosure
 * confirmation naming the underlying internal document and file.
 */
export default function PublishNewerVersionDialog({
  access,
  document: publishedDoc,
  busy,
  error,
  returnFocusFallbackRef,
  onAccessChange,
  onClose,
  onSubmit,
}: {
  access: WorkspaceAccess;
  document: TrustCenterDocument;
  busy: boolean;
  error: string;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
  onSubmit: (input: { version: number; confirmNonPublicDisclosure?: boolean }) => void;
}) {
  const canReadDocuments = reachesSection(access, "evidenceDocuments");
  const [selectedVersion, setSelectedVersion] = useState<number>();
  const [pendingConfirm, setPendingConfirm] = useState<PendingVersionConfirm | null>(null);
  const wasBusyRef = useRef(busy);
  const latestOnAccessChangeRef = useRef(onAccessChange);
  latestOnAccessChangeRef.current = onAccessChange;
  const serverError = useServerError(error, null);

  useEffect(() => {
    const wasBusy = wasBusyRef.current;
    wasBusyRef.current = busy;
    if ((wasBusy && !busy) || error) {
      setPendingConfirm(null);
    }
  }, [busy, error]);

  const versionsQuery = useQuery({
    queryKey: trustCenterKeys.evidenceDocumentVersions(access, publishedDoc.documentId),
    queryFn: ({ signal }) => loadAllDocumentVersions(access, publishedDoc.documentId, signal),
    enabled: canReadDocuments,
  });

  useEffect(() => {
    if (versionsQuery.error instanceof TrustCenterScopeError) {
      latestOnAccessChangeRef.current();
    }
  }, [versionsQuery.error]);

  const activeVersions = (versionsQuery.data?.versions ?? []).filter((item) => !item.tombstonedAt);
  const alternativeVersions = activeVersions.filter((item) => item.version !== publishedDoc.documentVersion);
  const defaultAlternative = alternativeVersions[0]?.version;

  useEffect(() => {
    if (selectedVersion === undefined && defaultAlternative !== undefined) {
      setSelectedVersion(defaultAlternative);
    }
  }, [selectedVersion, defaultAlternative]);

  const chosenVersion = selectedVersion !== undefined
    ? alternativeVersions.find((item) => item.version === selectedVersion)
    : undefined;

  const disabledReason = !canReadDocuments
    ? "Your workspace capabilities do not include reading Evidence documents."
    : versionsQuery.isPending
      ? "Wait for document versions to load."
      : versionsQuery.isError
        ? "Retry loading document versions first."
        : alternativeVersions.length === 0
          ? "Upload a new version in Evidence first."
          : !chosenVersion
            ? "Choose a version to publish."
            : undefined;

  function submit() {
    if (busy || disabledReason || !chosenVersion) return;
    const detail = versionsQuery.data?.detail.document;
    const classification = detail?.classification ?? "internal";
    if (requiresDisclosureConfirm(classification)) {
      setPendingConfirm({
        documentTitle: detail?.title ?? publishedDoc.documentTitle,
        classification,
        version: chosenVersion,
      });
      return;
    }
    serverError.submitted();
    onSubmit({ version: chosenVersion.version });
  }

  return (
    <>
      <FormDialog
        isOpen
        title="Publish newer version"
        subtitle={`${publishedDoc.publicTitle} · currently Version ${publishedDoc.documentVersion}`}
        submitLabel="Publish version"
        isSubmitting={busy}
        disabledReason={disabledReason}
        error={serverError.shown || undefined}
        returnFocusFallbackRef={returnFocusFallbackRef}
        onClose={onClose}
        onSubmit={submit}
      >
        {!canReadDocuments ? (
          <PageFailure
            kind="denied"
            headingLevel={3}
            announcement="status"
            title="Document versions cannot be listed"
            description="Reading Evidence documents requires contribution access. Ask a workspace administrator to update your presets."
          />
        ) : versionsQuery.isPending ? (
          <RegionSkeleton label="Loading document versions" rows={2} />
        ) : versionsQuery.isError ? (
          <PageFailure
            kind="load"
            headingLevel={3}
            title="Could not load document versions"
            onRetry={() => void versionsQuery.refetch()}
          />
        ) : alternativeVersions.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No other version uploaded"
            description="Upload a new version of this document in Evidence to replace the published copy in place."
            actions={(
              <Link
                href={workspaceHref("evidence", { section: "documents", document: publishedDoc.documentId })}
                hasUnderline
              >
                Open in Evidence
              </Link>
            )}
          />
        ) : (
          <Selector
            label="Version"
            placeholder="Choose a version"
            value={selectedVersion === undefined ? "" : String(selectedVersion)}
            onChange={(value) => {
              if (value) {
                setSelectedVersion(Number(value));
                serverError.edited();
              }
            }}
            options={alternativeVersions.map((item) => ({
              value: String(item.version),
              label: `Version ${item.version}, uploaded ${formatDate(item.uploadedAt)} (${item.fileName})`,
            }))}
            isDisabled={busy}
          />
        )}
      </FormDialog>
      <OverlayPresence value={pendingConfirm}>
        {(pending) => {
          const classificationLabel = classificationLabels[pending.classification];
          return (
            <ConfirmDialog
              isOpen
              onClose={() => {
                if (!busy) setPendingConfirm(null);
              }}
              title={`Publish ${classificationLabel} document publicly?`}
              description={disclosureConfirmDescription({
                documentTitle: pending.documentTitle,
                classification: pending.classification,
                version: pending.version.version,
                fileName: pending.version.fileName,
                publicTitle: publishedDoc.publicTitle,
              })}
              actionLabel="Publish publicly"
              actionVariant="primary"
              isBusy={busy}
              onConfirm={() => {
                serverError.submitted();
                onSubmit({
                  version: pending.version.version,
                  confirmNonPublicDisclosure: true,
                });
              }}
            />
          );
        }}
      </OverlayPresence>
    </>
  );
}
