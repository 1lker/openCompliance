import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../../ui/DateText";
import { Panel } from "../../ui/Panel";
import type { PublicTrustCenter } from "./types";

/** Framed record-level facts strip for the public Trust Center (`table-page` / LAYOUT-SPEC §3). */
export function PublicTrustCenterFacts({ data }: { data: PublicTrustCenter }) {
  return (
    <Panel>
      <MetadataList columns="multi" orientation="vertical" label={{ position: "top" }}>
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
      </MetadataList>
    </Panel>
  );
}
