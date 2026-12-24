import { useTranslation } from "react-i18next";
import { packListName } from "./frameworkFamilies";
import { TextLink } from "../ui/layout/TextLink";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { Facts, InlineActionText } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { packAttributions } from "./packAttributions";
import type { PackSummary } from "./transport";

/**
 * One supporting line at the end of a framework page: where the pack is adapted from, its edition and its licence, with
 * the full licence and source notes in a side panel behind a link. A pack with no short attribution, such as an
 * imported one, shows the link alone.
 */
export function PackLicenceTrigger({ pack, onOpen }: { pack: PackSummary; onOpen: () => void }) {
  const { t } = useTranslation("controls-frameworks");
  const attribution = pack.origin === "shipped" ? packAttributions[pack.framework] : undefined;
  return (
    <InlineActionText as="p" type="supporting">
      {attribution && <>{t("packAttribution", { source: attribution.source, edition: attribution.edition, licence: attribution.licence })}{" "}</>}
      <TextLink onClick={onOpen} color="inherit" type="inherit">{t("licenceNote")}</TextLink>
    </InlineActionText>
  );
}

/** Side drawer showing the full licence, source and edition notes for a framework pack. */
export function PackLicenceDrawer({ pack, isOpen, onClose }: { pack: PackSummary; isOpen: boolean; onClose: () => void }) {
  const { t } = useTranslation("controls-frameworks");
  return (
    <InfoDrawer title={t("licenceNote")} mark={{ kind: "framework", id: pack.framework }} subtitle={packListName(pack)} isOpen={isOpen}
      onClose={onClose}>
      <Facts
        placement="stack"
        items={[
          { label: t("licence"), value: <Text>{pack.licenceNote}</Text> },
          { label: t("source"), value: <Text>{pack.sourceNote}</Text> },
          { label: t("edition"), value: <Text>{pack.sourceEdition ?? pack.edition}</Text> },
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
