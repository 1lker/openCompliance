import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { ASTRYX_CREDIT, OPEN_COMPLIANCE_LICENSE } from "./credits";

/** What Open Compliance is and what its interface is built on, with the design system's license and link. */
export default function AboutDialog({ onClose }: { onClose: () => void }) {
  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open) onClose(); }} purpose="info">
      <DialogHeader title="About Open Compliance" onOpenChange={(open) => { if (!open) onClose(); }} />
      <VStack gap={4} padding={4}>
        <Text as="p">A self-hosted workspace for running compliance checks and reviewing their evidence.</Text>
        <MetadataList>
          <MetadataListItem label="License">{OPEN_COMPLIANCE_LICENSE.license}</MetadataListItem>
          <MetadataListItem label="License text">
            <Link href={OPEN_COMPLIANCE_LICENSE.licenseText} isExternalLink hasUnderline>Open Compliance license</Link>
          </MetadataListItem>
        </MetadataList>
        <VStack as="section" gap={2} aria-labelledby="about-design-system">
          <Heading level={3} id="about-design-system">
            Interface built with <Link href={ASTRYX_CREDIT.homepage} isExternalLink hasUnderline>{ASTRYX_CREDIT.name}</Link>
          </Heading>
          <Text as="p" type="supporting">
            {ASTRYX_CREDIT.name} is an open-source design system by {ASTRYX_CREDIT.author}. Open Compliance
            has one design language of its own, built on it.
          </Text>
          <MetadataList>
            <MetadataListItem label="Packages">
              <HStack gap={1} wrap="wrap">
                {ASTRYX_CREDIT.packages.map((name) => <Code key={name}>{name}</Code>)}
              </HStack>
            </MetadataListItem>
            <MetadataListItem label="License">{ASTRYX_CREDIT.license}</MetadataListItem>
            <MetadataListItem label="License text">
              <Link href={ASTRYX_CREDIT.licenseText} isExternalLink hasUnderline>{ASTRYX_CREDIT.name} license</Link>
            </MetadataListItem>
          </MetadataList>
        </VStack>
        <HStack justify="end">
          <Button label="Close" onClick={onClose} />
        </HStack>
      </VStack>
    </Dialog>
  );
}
