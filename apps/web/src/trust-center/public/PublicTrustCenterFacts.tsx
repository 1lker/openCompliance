import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { DateText } from "../../ui/DateText";
import { Facts } from "../../ui/layout";
import type { PublicTrustCenter } from "./types";

/** Record-level facts strip for the public Trust Center (`table-page` / LAYOUT-SPEC §3). */
export function PublicTrustCenterFacts({ data }: { data: PublicTrustCenter }) {
  if (!data.updatedAt) return null;
  return (
    <Facts placement="page">
      <MetadataListItem label="Last updated">
        <DateText value={data.updatedAt} withTime />
      </MetadataListItem>
    </Facts>
  );
}
