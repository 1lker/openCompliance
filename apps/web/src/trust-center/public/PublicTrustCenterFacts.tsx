import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../../ui/DateText";
import { Facts } from "../../ui/layout";
import type { PublicTrustCenter } from "./types";

/** Record-level facts strip for the public Trust Center (`table-page` / LAYOUT-SPEC §3). */
export function PublicTrustCenterFacts({ data }: { data: PublicTrustCenter }) {
  return (
    <Facts placement="page">
      <MetadataListItem label="Published documents">
        <Text hasTabularNumbers>{data.documents.length}</Text>
      </MetadataListItem>
      {data.subprocessorsEnabled && data.subprocessors.length > 0 && (
        <MetadataListItem label="Subprocessors">
          <Text hasTabularNumbers>{data.subprocessors.length}</Text>
        </MetadataListItem>
      )}
      <MetadataListItem label="Last updated">
        {data.updatedAt ? <DateText value={data.updatedAt} withTime /> : "Not updated yet"}
      </MetadataListItem>
    </Facts>
  );
}
