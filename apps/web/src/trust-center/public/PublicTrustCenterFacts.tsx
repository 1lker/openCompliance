import { useMediaQuery } from "@astryxdesign/core/hooks";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../../ui/DateText";
import { Panel } from "../../ui/Panel";
import type { PublicTrustCenter } from "./types";

const STACKED_QUERY = "(width < 40rem)";

/** Framed horizontal facts strip for the public Trust Center; stacks cleanly below 640 px. */
export function PublicTrustCenterFacts({ data }: { data: PublicTrustCenter }) {
  const stacked = useMediaQuery(STACKED_QUERY);
  const items = (
    <>
      <MetadataListItem label="Published documents">
        <Text hasTabularNumbers>{data.documents.length}</Text>
      </MetadataListItem>
      {data.subprocessorsEnabled && (
        <MetadataListItem label="Subprocessors">
          <Text hasTabularNumbers>{data.subprocessors.length}</Text>
        </MetadataListItem>
      )}
      <MetadataListItem label="Last updated">
        {data.updatedAt ? <DateText value={data.updatedAt} withTime /> : "Not updated yet"}
      </MetadataListItem>
    </>
  );

  return (
    <Panel>
      {stacked ? (
        <MetadataList label={{ position: "top" }}>{items}</MetadataList>
      ) : (
        <MetadataList orientation="horizontal">{items}</MetadataList>
      )}
    </Panel>
  );
}
