import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { packAttributions } from "./packAttributions";
import type { PackSummary } from "./transport";

/**
 * One supporting line under a framework's title: where the pack is adapted from, its edition and its licence, with
 * the full licence and source notes in a side panel behind a link. A pack with no short attribution, such as an
 * imported one, shows the link alone. The link flows inline with the text on desktop so a long attribution wraps
 * without orphaning it; on narrow screens it takes its own row so a full touch target does not stretch the text's
 * line spacing.
 */
export default function PackLicence({ pack }: { pack: PackSummary }) {
  const [open, setOpen] = useState(false);
  const attribution = pack.origin === "shipped" ? packAttributions[pack.framework] : undefined;
  return (
    <>
      <Text as="p" type="supporting" className="framework-licence">
        {attribution && <>Adapted from {attribution.source}, {attribution.edition} · {attribution.licence}.{" "}</>}
        <Link onClick={() => setOpen(true)} hasUnderline type="inherit">Licence note</Link>
      </Text>
      <InfoDrawer title="Licence note" mark={{ kind: "framework", id: pack.framework }} subtitle={pack.name} isOpen={open}
        onClose={() => setOpen(false)}>
        <MetadataList label={{ position: "top" }}>
          <MetadataListItem label="Licence"><Text>{pack.licenceNote}</Text></MetadataListItem>
          <MetadataListItem label="Source"><Text>{pack.sourceNote}</Text></MetadataListItem>
          <MetadataListItem label="Edition"><Text>{pack.sourceEdition ?? pack.edition}</Text></MetadataListItem>
        </MetadataList>
      </InfoDrawer>
    </>
  );
}
