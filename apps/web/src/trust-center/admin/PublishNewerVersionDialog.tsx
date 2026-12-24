import { useTranslation } from "react-i18next";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { classificationLabels, type Classification, type DocumentVersion } from "../../evidence-documents/transport";
import { workspaceHref } from "../../routes/paths";
import { useServerError } from "../../ui/feedback";
import { DateField, toDateValue } from "../../ui/DateField";
import { formatCount, formatDate } from "../../ui/format";
import { PageFailure } from "../../ui/layout";
import { ConfirmDialog, FormDialog } from "../../ui/overlay/Dialogs";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { reachesSection } from "../../workspace-session/capabilities";
import { trustCenterKeys } from "../queries";
import { TrustCenterScopeError } from "../transport";
import type { TrustCenterDocument } from "../types";
import { endedDayStatus } from "./endedDay";
import {
  disclosureConfirmDescription,
  loadAllDocumentVersions,
  requiresDisclosureConfirm,
} from "./disclosureConfirm";
import { useMissingInput } from "../../ui/forms/useMissingInput";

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
  onSubmit: (input: { version: number; validUntil?: string | null; confirmNonPublicDisclosure?: boolean }) => void;
}) {
  const { t } = useTranslation("trust-center");
  const canReadDocuments = reachesSection(access, "evidenceDocuments");
  const [selectedVersion, setSelectedVersion] = useState<number>();
  const [validUntil, setValidUntil] = useState(publishedDoc.validUntil ?? "");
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
  // Only a newer version is chosen beforehand: an older one is put back on the page only by a deliberate choice.
  const defaultAlternative = alternativeVersions.find((item) => item.version > publishedDoc.documentVersion)?.version;

  useEffect(() => {
    if (selectedVersion === undefined && defaultAlternative !== undefined) {
      setSelectedVersion(defaultAlternative);
    }
  }, [selectedVersion, defaultAlternative]);

  const chosenVersion = selectedVersion !== undefined
    ? alternativeVersions.find((item) => item.version === selectedVersion)
    : undefined;

  const isWaiting = canReadDocuments && versionsQuery.isPending;
  // Without access, after a failed read and with no other version, the dialog itself says why and what to do.
  const canPublish = canReadDocuments && !isWaiting && !versionsQuery.isError && alternativeVersions.length > 0;

  /** Sent only when it changed, so an end nobody touched stays. */
  const changedEnd = validUntil !== (publishedDoc.validUntil ?? "") ? { validUntil: validUntil || null } : {};

  function submit() {
    if (busy || !canPublish || !chosenVersion) return;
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
    onSubmit({ version: chosenVersion.version, ...changedEnd });
  }

  const { showMissing, missingStatus } = useMissingInput(chosenVersion ? null : ["version", t("publish.which")]);
  return (
    <>
      <FormDialog
        cancelLabel={t("cancel")}
        isOpen
        title={t("publish.newer")}
        subtitle={t("publish.current", { title: publishedDoc.publicTitle, version: formatCount(publishedDoc.documentVersion) })}
        submitLabel={t("publish.version")}
        isSubmitting={busy}
        onMissing={showMissing}
        isSubmitDisabled={!canPublish}
        disabledReason={isWaiting ? t("publish.waitVersions") : undefined}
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
            title={t("publish.cannotList")}
            description={t("publish.permissions")}
          />
        ) : versionsQuery.isPending ? (
          <RegionSkeleton label={t("publish.loadingDocument")} rows={2} />
        ) : versionsQuery.isError ? (
          <PageFailure
            kind="load"
            headingLevel={3}
            title={t("publish.versionsFailed")}
            onRetry={() => void versionsQuery.refetch()}
          />
        ) : alternativeVersions.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={t("publish.noOther")}
            description={t("publish.replace")}
            actions={(
              <Link
                href={workspaceHref("evidence", { section: "documents", document: publishedDoc.documentId })}
              >
                {t("publish.openEvidence")}
              </Link>
            )}
          />
        ) : (
          <>
            <Selector
              label={t("document.version")} status={missingStatus("version")}
              placeholder={t("publish.chooseVersion")}
              value={selectedVersion === undefined ? "" : String(selectedVersion)}
              onChange={(value) => {
                if (value) {
                  setSelectedVersion(Number(value));
                  serverError.edited();
                }
              }}
              options={alternativeVersions.map((item) => ({
                value: String(item.version),
                label: t("publish.option", { version: formatCount(item.version), date: formatDate(item.uploadedAt), file: item.fileName }),
              }))}
              isDisabled={busy}
            />
            <DateField
              label={t("document.validUntil")}
              description={t("document.validUntilHint")}
              value={toDateValue(validUntil)}
              status={endedDayStatus(validUntil, t)}
              onChange={(value) => { setValidUntil(value ?? ""); serverError.edited(); }}
              hasClear
              isOptional
              isDisabled={busy}
            />
          </>
        )}
      </FormDialog>
      <OverlayPresence value={pendingConfirm}>
        {(pending) => {
          const classificationLabel = classificationLabels[pending.classification];
          const onRequest = publishedDoc.access === "on_request";
          return (
            <ConfirmDialog
              cancelLabel={t("cancel")}
              isOpen
              onClose={() => {
                if (!busy) setPendingConfirm(null);
              }}
              title={t(onRequest ? "publish.onRequest.confirm" : "publish.confirm", { classification: classificationLabel })}
              description={disclosureConfirmDescription({
                documentTitle: pending.documentTitle,
                classification: pending.classification,
                version: pending.version.version,
                fileName: pending.version.fileName,
                publicTitle: publishedDoc.publicTitle,
                access: publishedDoc.access,
              })}
              actionLabel={t(onRequest ? "publish.onRequest.action" : "publish.public")}
              actionVariant="primary"
              isBusy={busy}
              onConfirm={() => {
                serverError.submitted();
                onSubmit({
                  version: pending.version.version,
                  ...changedEnd,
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
