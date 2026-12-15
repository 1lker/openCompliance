import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { ContentStack, Facts, InlineRow, TightStack } from "../ui/layout";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { ASTRYX_CREDIT, OPEN_COMPLIANCE_LICENSE } from "./credits";
import { releaseLabel, releaseQuery } from "./release";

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
                <Link href={OPEN_COMPLIANCE_LICENSE.licenseText} isExternalLink hasUnderline>
                  Open Compliance license
                </Link>
              ),
            },
          ]}
        />
      </ContentStack>
      <ContentStack as="section" aria-labelledby="about-design-system">
        <TightStack>
          <Heading level={3} id="about-design-system">
            Interface built with <Link href={ASTRYX_CREDIT.homepage} isExternalLink hasUnderline>{ASTRYX_CREDIT.name}</Link>
          </Heading>
          <Text as="p" color="secondary">
            {ASTRYX_CREDIT.name} is an open-source design system by {ASTRYX_CREDIT.author}. Open Compliance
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
                  {ASTRYX_CREDIT.packages.map((name) => <Code key={name}>{name}</Code>)}
                </InlineRow>
              ),
            },
            { label: "License", value: ASTRYX_CREDIT.license },
            {
              label: "License text",
              value: (
                <Link href={ASTRYX_CREDIT.licenseText} isExternalLink hasUnderline>
                  {ASTRYX_CREDIT.name} license
                </Link>
              ),
            },
          ]}
        />
      </ContentStack>
    </InfoDialog>
  );
}
