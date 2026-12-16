import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { ContentStack, Facts, InlineRow, MachineText, TightStack } from "../ui/layout";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { ASTRYX_CREDIT, OPEN_COMPLIANCE_LICENSE } from "./credits";
import { releaseLabel, releaseQuery } from "./release";
import { TextLink } from "../ui/layout/TextLink";

/**
 * What Open Compliance is and what its interface is built on, with the design system's license and link.
 * The visible Close button is the only control named Close: the header has no close button of its own.
 * Astryx still closes an info dialog on Escape and on a click outside it.
 * The version is the server's release, asked for once when the dialog first opens.
 */
export default function AboutDialog({ isOpen = true, onClose }: { isOpen?: boolean; onClose: () => void }) {
  const release = useQuery({ ...releaseQuery, enabled: isOpen });
  const version = release.data !== undefined
    ? releaseLabel(release.data)
    : release.isError ? "Not available" : "Checking…";
  return (
    <InfoDialog isOpen={isOpen} title="About Open Compliance" hasHeaderClose={false} onClose={onClose}>
      <ContentStack as="section" aria-labelledby="about-open-compliance">
        <TightStack>
          <Heading level={3} id="about-open-compliance">Open Compliance</Heading>
          <Text as="p" color="secondary">
            A self-hosted workspace for running compliance checks and reviewing their evidence.
          </Text>
        </TightStack>
        <Facts
          placement="peek"
          items={[
            { label: "Version", value: version },
            { label: "License", value: OPEN_COMPLIANCE_LICENSE.license },
            {
              label: "License text",
              value: (
                <TextLink href={OPEN_COMPLIANCE_LICENSE.licenseText} isExternalLink>
                  Open Compliance license
                </TextLink>
              ),
            },
          ]}
        />
      </ContentStack>
      <ContentStack as="section" aria-labelledby="about-design-system">
        <TightStack>
          <Heading level={3} id="about-design-system">
            Interface built with {ASTRYX_CREDIT.name}
          </Heading>
          <Text as="p" color="secondary">
            <TextLink href={ASTRYX_CREDIT.homepage} isExternalLink>{ASTRYX_CREDIT.name}</TextLink> is an open-source design
            system by {ASTRYX_CREDIT.author}. Open Compliance
            has one design language of its own, built on it.
          </Text>
        </TightStack>
        <Facts
          placement="peek"
          items={[
            {
              label: "Packages",
              value: (
                <InlineRow>
                  {ASTRYX_CREDIT.packages.map((name) => <MachineText key={name}>{name}</MachineText>)}
                </InlineRow>
              ),
            },
            { label: "License", value: ASTRYX_CREDIT.license },
            {
              label: "License text",
              value: (
                <TextLink href={ASTRYX_CREDIT.licenseText} isExternalLink>
                  {ASTRYX_CREDIT.name} license
                </TextLink>
              ),
            },
          ]}
        />
      </ContentStack>
    </InfoDialog>
  );
}
