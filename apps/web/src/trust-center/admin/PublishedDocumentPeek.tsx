import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { formatBytes } from "../../evidence-documents/transport";
import { workspaceHref } from "../../routes/paths";
import { DateText } from "../../ui/DateText";
import { Identifier } from "../../ui/Identifier";
import { ContentStack, Facts, InlineFact, InlineFacts, TightStack } from "../../ui/layout";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { PeekBlock } from "../../ui/overlay/PeekBlock";
import { PeekPanel } from "../../ui/overlay/PeekPanel";
import { Person } from "../../ui/Person";
import { LifecycleText } from "../../ui/status/LifecycleText";
import { WrittenText } from "../../ui/WrittenText";
import { publicDocumentDownloadHref } from "../transport";
import type { TrustCenterDocument } from "../types";

export const TRUST_CENTER_PEEK_ID = "trust-center-peek";

/**
 * DESIGN.md section 1.3 read-only peek for one Trust Center publication.
 * No Panel or Card inside the drawer; destructive Withdraw lives in MoreMenu.
 */
export default function PublishedDocumentPeek({
  slug,
  publicVisible,
  documentId,
  document,
  notFound,
  isBusy,
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  onRequestEdit,
  onRequestNewerVersion,
  onRequestWithdraw,
}: {
  slug: string;
  publicVisible: boolean;
  documentId: string | null;
  document: TrustCenterDocument | undefined;
  notFound: boolean;
  isBusy: boolean;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
  onClose: () => void;
  onRequestEdit: (document: TrustCenterDocument) => void;
  onRequestNewerVersion: (document: TrustCenterDocument) => void;
  onRequestWithdraw: (document: TrustCenterDocument) => void;
}) {
  const active = document !== undefined || notFound
    ? { documentId, document, notFound }
    : null;
  return (
    <OverlayPresence value={active}>
      {(current) => (
        <PublishedDocumentPeekBody
          slug={slug}
          publicVisible={publicVisible}
          documentId={current.documentId}
          document={current.document}
          notFound={current.notFound}
          isBusy={isBusy}
          hasNavigation={hasNavigation}
          onPrevious={onPrevious}
          onNext={onNext}
          onClose={onClose}
          onRequestEdit={onRequestEdit}
          onRequestNewerVersion={onRequestNewerVersion}
          onRequestWithdraw={onRequestWithdraw}
        />
      )}
    </OverlayPresence>
  );
}

function PublishedDocumentPeekBody({
  slug,
  publicVisible,
  documentId,
  document,
  notFound,
  isBusy,
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  onRequestEdit,
  onRequestNewerVersion,
  onRequestWithdraw,
}: {
  slug: string;
  publicVisible: boolean;
  documentId: string | null;
  document: TrustCenterDocument | undefined;
  notFound: boolean;
  isBusy: boolean;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
  onClose: () => void;
  onRequestEdit: (document: TrustCenterDocument) => void;
  onRequestNewerVersion: (document: TrustCenterDocument) => void;
  onRequestWithdraw: (document: TrustCenterDocument) => void;
}) {
  const activeDocument = notFound ? undefined : document;
  const published = activeDocument?.status === "published";
  const statusTimestamp = activeDocument
    ? (published ? activeDocument.publishedAt : activeDocument.withdrawnAt)
    : null;
  const statusDetail = statusTimestamp ? <DateText value={statusTimestamp} withTime /> : undefined;

  return (
    <PeekPanel
      title={activeDocument ? activeDocument.publicTitle : "Document not found"}
      isOpen
      isBusy={isBusy}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      headerEndContent={activeDocument && published ? (
        <MoreMenu
          data-trust-center-peek-actions={activeDocument.id}
          label={`More actions for ${activeDocument.publicTitle}`}
          alignment="end"
          items={[
            {
              label: "Edit details",
              isDisabled: isBusy,
              onClick: () => onRequestEdit(activeDocument),
            },
            {
              label: "Publish newer version",
              isDisabled: isBusy,
              onClick: () => onRequestNewerVersion(activeDocument),
            },
            {
              label: "Withdraw document",
              variant: "destructive" as const,
              isDisabled: isBusy,
              onClick: () => onRequestWithdraw(activeDocument),
            },
          ]}
        />
      ) : undefined}
      focusKey={documentId}
      footer={activeDocument ? (
        <Button
          label="Open in Evidence"
          variant="secondary"
          href={workspaceHref("evidence", { section: "documents", document: activeDocument.documentId })}
        />
      ) : undefined}
    >
      {!activeDocument ? (
        <ContentStack id={TRUST_CENTER_PEEK_ID}>
          <EmptyState
            isCompact
            headingLevel={3}
            title="Document not found"
            description="This Trust Center publication could not be found in this workspace."
          />
        </ContentStack>
      ) : (
        <>
          <ContentStack id={TRUST_CENTER_PEEK_ID}>
            <LifecycleText
              kind="trust_center_document"
              state={activeDocument.status}
              detail={statusDetail}
            />
            <Facts placement="peek">
              {activeDocument.documentTitle !== activeDocument.publicTitle ? (
                <MetadataListItem label="Document">
                  <TightStack>
                    <WrittenText><bdi>{activeDocument.documentTitle}</bdi></WrittenText>
                    <Text type="supporting" color="secondary">Version {activeDocument.documentVersion}</Text>
                  </TightStack>
                </MetadataListItem>
              ) : (
                <MetadataListItem label="Version">
                  <Text hasTabularNumbers>{activeDocument.documentVersion}</Text>
                </MetadataListItem>
              )}
              <MetadataListItem label="File">
                <InlineFacts tone="body">
                  <InlineFact><bdi>{activeDocument.fileName}</bdi></InlineFact>
                  <InlineFact>{formatBytes(activeDocument.sizeBytes)}</InlineFact>
                </InlineFacts>
              </MetadataListItem>
              <MetadataListItem label="Published by">
                <Person
                  person={activeDocument.publishedBy}
                  secondary={!published ? <DateText value={activeDocument.publishedAt} withTime /> : undefined}
                  inline
                />
              </MetadataListItem>
              {activeDocument.updatedBy && (
                <MetadataListItem label="Updated by">
                  <Person
                    person={activeDocument.updatedBy}
                    secondary={activeDocument.updatedAt ? <DateText value={activeDocument.updatedAt} withTime /> : undefined}
                    inline
                  />
                </MetadataListItem>
              )}
              {!published && activeDocument.withdrawnBy && (
                <MetadataListItem label="Withdrawn by">
                  <Person
                    person={activeDocument.withdrawnBy}
                    secondary={activeDocument.withdrawnAt ? <DateText value={activeDocument.withdrawnAt} withTime /> : undefined}
                    inline
                  />
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>
          {activeDocument.publicSummary && (
            <PeekBlock title="Public summary">
              <WrittenText>{activeDocument.publicSummary}</WrittenText>
            </PeekBlock>
          )}
          <PeekBlock title="Details">
            <Facts placement="peek">
              <MetadataListItem label="Fingerprint">
                <Identifier value={activeDocument.digest} label="document fingerprint" />
              </MetadataListItem>
            </Facts>
          </PeekBlock>
          {published && publicVisible && activeDocument.access === "public" && (
            <PeekBlock>
              <Link
                href={publicDocumentDownloadHref(slug, activeDocument.id)}
                download={activeDocument.fileName}
              >
                Download public copy
              </Link>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
