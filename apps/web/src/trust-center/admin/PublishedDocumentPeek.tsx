import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { formatBytes } from "../../evidence-documents/transport";
import { workspaceHref } from "../../routes/paths";
import { DateText } from "../../ui/DateText";
import { Identifier } from "../../ui/Identifier";
import { InfoDrawer } from "../../ui/overlay/InfoDrawer";
import { Person } from "../../ui/Person";
import { Region } from "../../ui/Region";
import { LifecycleText } from "../../ui/status/LifecycleText";
import { WrittenText } from "../../ui/WrittenText";
import { publicDocumentDownloadHref } from "../transport";
import type { TrustCenterDocument } from "../types";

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
        <VStack gap={0} data-trust-center-peek="true">
          <EmptyState
            isCompact
            headingLevel={3}
            title="Document not found"
            description="This Trust Center publication could not be found in this workspace."
          />
        </VStack>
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
      <VStack gap={5} data-trust-center-peek="true">
        <LifecycleText
          kind="record"
          state={published ? "active" : "withdrawn"}
          detail={statusDetail}
        />
        <MetadataList label={{ position: "top" }}>
          <MetadataListItem label="Evidence document">
            <VStack gap={0.5}>
              <WrittenText><bdi>{document.documentTitle}</bdi></WrittenText>
              <Text type="supporting" color="secondary">Version {document.documentVersion}</Text>
            </VStack>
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
        </MetadataList>
        {document.publicSummary && (
          <>
            <Divider />
            <Region title="Public summary" level={3}>
              <WrittenText>{document.publicSummary}</WrittenText>
            </Region>
          </>
        )}
        <Divider />
        <HStack gap={4} wrap="wrap">
          {published && (
            <Link href={publicDocumentDownloadHref(slug, document.id)} download={document.fileName} hasUnderline>
              Download public copy
            </Link>
          )}
          <Link href={workspaceHref("evidence", { section: "documents", document: document.documentId })} hasUnderline>
            Open in Evidence
          </Link>
        </HStack>
      </VStack>
    </InfoDrawer>
  );
}
