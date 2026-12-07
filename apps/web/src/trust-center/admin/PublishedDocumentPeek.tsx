import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { formatBytes } from "../../evidence-documents/transport";
import { workspaceHref } from "../../routes/paths";
import { DateText } from "../../ui/DateText";
import { Identifier } from "../../ui/Identifier";
import { ContentStack, Facts, InlineRow, TightStack } from "../../ui/layout";
import { InfoDrawer } from "../../ui/overlay/InfoDrawer";
import { PeekBlock } from "../../ui/overlay/PeekBlock";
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
  document,
  notFound,
  isBusy,
  onClose,
  onRequestWithdraw,
}: {
  slug: string;
  document: TrustCenterDocument | undefined;
  notFound: boolean;
  isBusy: boolean;
  onClose: () => void;
  onRequestWithdraw: (document: TrustCenterDocument) => void;
}) {
  const isOpen = document !== undefined || notFound;
  if (!isOpen) return null;

  if (notFound || !document) {
    return (
      <InfoDrawer title="Document not found" isOpen onClose={onClose}>
        <ContentStack id={TRUST_CENTER_PEEK_ID}>
          <EmptyState
            isCompact
            headingLevel={3}
            title="Document not found"
            description="This Trust Center publication could not be found in this workspace."
          />
        </ContentStack>
      </InfoDrawer>
    );
  }

  const published = document.status === "published";
  const statusDetail = published
    ? <>Published <DateText value={document.publishedAt} withTime /></>
    : document.withdrawnAt
      ? <>Withdrawn <DateText value={document.withdrawnAt} withTime /></>
      : undefined;

  return (
    <InfoDrawer
      title={document.publicTitle}
      subtitle={published ? "Published document" : "Withdrawn document"}
      isOpen
      isBusy={isBusy}
      onClose={onClose}
      footer={published ? (
        <MoreMenu
          data-trust-center-peek-actions={document.id}
          label={`More actions for ${document.publicTitle}`}
          alignment="end"
          items={[
            {
              label: "Withdraw document",
              variant: "destructive" as const,
              isDisabled: isBusy,
              onClick: () => onRequestWithdraw(document),
            },
          ]}
        />
      ) : undefined}
    >
      <ContentStack id={TRUST_CENTER_PEEK_ID}>
        <LifecycleText
          kind="record"
          state={published ? "active" : "withdrawn"}
          detail={statusDetail}
        />
        <Facts placement="peek">
          <MetadataListItem label="Evidence document">
            <TightStack>
              <WrittenText><bdi>{document.documentTitle}</bdi></WrittenText>
              <Text type="supporting" color="secondary">Version {document.documentVersion}</Text>
            </TightStack>
          </MetadataListItem>
          <MetadataListItem label="File">
            <Text>
              <bdi>{document.fileName}</bdi> · {formatBytes(document.sizeBytes)}
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Published by">
            <Person
              person={document.publishedBy}
              secondary={<DateText value={document.publishedAt} withTime />}
              inline
            />
          </MetadataListItem>
          {!published && document.withdrawnBy && (
            <MetadataListItem label="Withdrawn by">
              <Person
                person={document.withdrawnBy}
                secondary={document.withdrawnAt ? <DateText value={document.withdrawnAt} withTime /> : undefined}
                inline
              />
            </MetadataListItem>
          )}
          <MetadataListItem label="Fingerprint">
            <Identifier value={document.digest} label="document fingerprint" />
          </MetadataListItem>
        </Facts>
      </ContentStack>
      {document.publicSummary && (
        <PeekBlock title="Public summary">
          <WrittenText>{document.publicSummary}</WrittenText>
        </PeekBlock>
      )}
      <PeekBlock>
        <InlineRow>
          {published && (
            <Link href={publicDocumentDownloadHref(slug, document.id)} download={document.fileName} hasUnderline>
              Download public copy
            </Link>
          )}
          <Link href={workspaceHref("evidence", { section: "documents", document: document.documentId })} hasUnderline>
            Open in Evidence
          </Link>
        </InlineRow>
      </PeekBlock>
    </InfoDrawer>
  );
}
