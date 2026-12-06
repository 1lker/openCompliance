import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { formatBytes } from "../../evidence-documents/transport";
import { DateText } from "../../ui/DateText";
import { Fact } from "../../ui/Fact";
import { Panel } from "../../ui/Panel";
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
        <Panel as="ul" layout="rows" aria-label="Published documents">
          {documents.map((doc) => (
            <li key={doc.id}>
              <RowWithAction
                summary={(
                  <VStack gap={1}>
                    <Text weight="semibold">{doc.title}</Text>
                    <Text type="supporting" color="secondary" className="oc-facts-line">
                      <Fact><bdi>{doc.fileName}</bdi></Fact>
                      <Fact>{formatBytes(doc.sizeBytes)}</Fact>
                      <Fact>Published <DateText value={doc.publishedAt} /></Fact>
                    </Text>
                    {doc.summary && (
                      <WrittenText type="supporting" color="secondary">{doc.summary}</WrittenText>
                    )}
                  </VStack>
                )}
                action={(
                  <Link href={doc.downloadPath} download={doc.fileName} hasUnderline aria-label={`Download ${doc.title}`}>
                    Download
                  </Link>
                )}
              />
            </li>
          ))}
        </Panel>
      )}
    </Region>
  );
}
