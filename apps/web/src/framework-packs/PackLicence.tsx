import { packListName } from "./frameworkFamilies";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { Facts, InlineActionText } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { packAttributions } from "./packAttributions";
import type { PackSummary } from "./transport";

/**
 * One supporting line under a framework's title: where the pack is adapted from, its edition and its licence, with
 * the full licence and source notes in a side panel behind a link. A pack with no short attribution, such as an
 * imported one, shows the link alone.
 */
export function PackLicenceTrigger({ pack, onOpen }: { pack: PackSummary; onOpen: () => void }) {
  const attribution = pack.origin === "shipped" ? packAttributions[pack.framework] : undefined;
  return (
    <InlineActionText as="p" type="supporting">
      {attribution && <>Adapted from {attribution.source}, {attribution.edition} ({attribution.licence}).{" "}</>}
      <Link onClick={onOpen} color="inherit" type="inherit" hasUnderline>Licence note</Link>
    </InlineActionText>
  );
}

/** Side drawer showing the full licence, source and edition notes for a framework pack. */
export function PackLicenceDrawer({ pack, isOpen, onClose }: { pack: PackSummary; isOpen: boolean; onClose: () => void }) {
  return (
    <InfoDrawer title="Licence note" mark={{ kind: "framework", id: pack.framework }} subtitle={packListName(pack)} isOpen={isOpen}
      onClose={onClose}>
      <Facts
        placement="peek"
        items={[
          { label: "Licence", value: <Text>{pack.licenceNote}</Text> },
          { label: "Source", value: <Text>{pack.sourceNote}</Text> },
          { label: "Edition", value: <Text>{pack.sourceEdition ?? pack.edition}</Text> },
        ]}
      />
    </InfoDrawer>
  );
}

export default function PackLicence({ pack }: { pack: PackSummary }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <PackLicenceTrigger pack={pack} onOpen={() => setOpen(true)} />
      <PackLicenceDrawer pack={pack} isOpen={open} onClose={() => setOpen(false)} />
    </>
  );
}
