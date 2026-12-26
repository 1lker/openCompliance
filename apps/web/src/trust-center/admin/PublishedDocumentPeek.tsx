import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { formatBytes } from "../../evidence-documents/transport";
import { workspaceHref } from "../../routes/paths";
import { formatCount } from "../../ui/format";
import { DateText } from "../../ui/DateText";
import { Identifier } from "../../ui/Identifier";
import { ContentStack, Facts, InlineFact, InlineFacts, TightStack } from "../../ui/layout";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { PeekBlock } from "../../ui/overlay/PeekBlock";
import { PeekPanel } from "../../ui/overlay/PeekPanel";
import { Person } from "../../ui/Person";
import { TrustStatus } from "../TrustStatus";
import { WrittenText } from "../../ui/WrittenText";
import { publicDocumentDownloadHref } from "../transport";
import type { TrustCenterDocument } from "../types";
import { PeekNotFound } from "../../ui/states";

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
  const { t } = useTranslation("trust-center");
  const activeDocument = notFound ? undefined : document;
  const published = activeDocument?.status === "published";
  const statusTimestamp = activeDocument
    ? (published ? activeDocument.publishedAt : activeDocument.withdrawnAt)
    : null;
  const statusDetail = statusTimestamp ? <DateText value={statusTimestamp} withTime /> : undefined;

  return (
    <PeekPanel
      title={activeDocument ? activeDocument.publicTitle : t("document.notFound")}
      status={activeDocument ? (
        <TrustStatus kind="trust_center_document" state={activeDocument.status} detail={statusDetail} />
      ) : undefined}
      isOpen
      isBusy={isBusy}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      headerEndContent={activeDocument && published ? (
        <MoreMenu
          data-trust-center-peek-actions={activeDocument.id}
          label={t("document.more", { title: activeDocument.publicTitle })}
          alignment="end"
          items={[
            {
              label: t("document.editDetails"),
              isDisabled: isBusy,
              onClick: () => onRequestEdit(activeDocument),
            },
            {
              label: t("publish.newer"),
              isDisabled: isBusy,
              onClick: () => onRequestNewerVersion(activeDocument),
            },
            {
              label: t("document.withdraw"),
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
          label={t("publish.openEvidence")}
          variant="secondary"
          href={workspaceHref("evidence", { section: "documents", document: activeDocument.documentId })}
        />
      ) : undefined}
    >
      {!activeDocument ? (
        <ContentStack id={TRUST_CENTER_PEEK_ID}>
          <PeekNotFound title={t("document.notFound")} description={t("document.missing")} />
        </ContentStack>
      ) : (
        <>
          <ContentStack id={TRUST_CENTER_PEEK_ID}>
            <Facts placement="peek">
              {activeDocument.documentTitle !== activeDocument.publicTitle ? (
                <MetadataListItem label={t("document.name")}>
                  <TightStack>
                    <WrittenText><bdi>{activeDocument.documentTitle}</bdi></WrittenText>
                    <Text type="supporting" color="secondary">{t("document.number", { version: formatCount(activeDocument.documentVersion) })}</Text>
                  </TightStack>
                </MetadataListItem>
              ) : (
                <MetadataListItem label={t("document.version")}>
                  <Text hasTabularNumbers>{formatCount(activeDocument.documentVersion)}</Text>
                </MetadataListItem>
              )}
              <MetadataListItem label={t("document.file")}>
                <InlineFacts tone="body">
                  <InlineFact><bdi>{activeDocument.fileName}</bdi></InlineFact>
                  <InlineFact>{formatBytes(activeDocument.sizeBytes)}</InlineFact>
                </InlineFacts>
              </MetadataListItem>
              {published && (
                <MetadataListItem label={t("document.who")}>
                  <TightStack>
                    <Text>{t(activeDocument.access === "public" ? "document.anyone" : "document.request")}</Text>
                    {!publicVisible && activeDocument.access === "public" && (
                      <Text type="supporting" color="secondary">{t("document.whileVisible")}</Text>
                    )}
                  </TightStack>
                </MetadataListItem>
              )}
              {activeDocument.unstamped && (
                <MetadataListItem label={t("document.requester")}>
                  <Text>{t("document.unstamped")}</Text>
                </MetadataListItem>
              )}
              <MetadataListItem label={t("document.publisher")}>
                <Person
                  person={activeDocument.publishedBy}
                  secondary={!published ? <DateText value={activeDocument.publishedAt} withTime /> : undefined}
                  inline
                />
              </MetadataListItem>
              {activeDocument.validUntil && (
                <MetadataListItem label={t("document.validUntil")}>
                  <DateText value={activeDocument.validUntil} />
                </MetadataListItem>
              )}
              {activeDocument.updatedBy && (
                <MetadataListItem label={t("document.editor")}>
                  <Person
                    person={activeDocument.updatedBy}
                    secondary={activeDocument.updatedAt ? <DateText value={activeDocument.updatedAt} withTime /> : undefined}
                    inline
                  />
                </MetadataListItem>
              )}
              {!published && activeDocument.withdrawnBy && (
                <MetadataListItem label={t("document.remover")}>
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
            <PeekBlock title={t("document.summary")}>
              <WrittenText>{activeDocument.publicSummary}</WrittenText>
            </PeekBlock>
          )}
          <PeekBlock title={t("document.details")}>
            <Facts placement="peek">
              <MetadataListItem label={t("document.fingerprint")}>
                <Identifier value={activeDocument.digest} label={t("document.digest")} />
              </MetadataListItem>
            </Facts>
          </PeekBlock>
          {published && publicVisible && activeDocument.access === "public" && (
            <PeekBlock>
              <Link
                href={publicDocumentDownloadHref(slug, activeDocument.id)}
                download={activeDocument.fileName}
              >
                {t("document.download")}
              </Link>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
