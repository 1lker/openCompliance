import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { formatBytes } from "../../evidence-documents/transport";
import { DateText } from "../../ui/DateText";
import { DividerRows, InlineFact, InlineFacts, ItemLines } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { RowWithAction } from "../../ui/RowWithAction";
import { WrittenText } from "../../ui/WrittenText";
import type { PublicTrustCenterDocument } from "./types";

function documentCountText(count: number): string {
  return count === 1 ? "1 document" : `${count} documents`;
}

/** Public list of currently published documents with direct anonymous download links. */
export function PublicDocumentsSection({ documents }: { documents: readonly PublicTrustCenterDocument[] }) {
  return (
    <Region
      title="Published documents"
      level={2}
      meta={documents.length > 0 ? documentCountText(documents.length) : undefined}
      description="Approved security documents available for download."
    >
      {documents.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No published documents"
          description="No security documents have been published to this Trust Center yet."
        />
      ) : (
        <DividerRows as="ul" aria-label="Published documents">
          {documents.map((doc) => (
            <RowWithAction
              key={doc.id}
              summary={(
                <ItemLines
                  lead={<Text weight="semibold">{doc.title}</Text>}
                  supporting={(
                    <InlineFacts>
                      <InlineFact><bdi>{doc.fileName}</bdi></InlineFact>
                      <InlineFact>{formatBytes(doc.sizeBytes)}</InlineFact>
                      <InlineFact>Published <DateText value={doc.publishedAt} /></InlineFact>
                    </InlineFacts>
                  )}
                  body={doc.summary ? <WrittenText color="secondary">{doc.summary}</WrittenText> : undefined}
                />
              )}
              action={(
                <Link href={doc.downloadPath} download={doc.fileName} hasUnderline aria-label={`Download ${doc.title}`}>
                  Download
                </Link>
              )}
            />
          ))}
        </DividerRows>
      )}
    </Region>
  );
}
