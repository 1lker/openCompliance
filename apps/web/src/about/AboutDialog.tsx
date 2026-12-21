import { Trans, useTranslation } from "react-i18next";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { ContentStack, Facts, InlineRow, MachineText, TightStack } from "../ui/layout";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { ASTRYX_CREDIT, OPEN_COMPLIANCE_LICENSE } from "./credits";
import { releaseLabel, releaseQuery } from "./release";
import type { NewerRelease } from "./releaseUpdate";
import { TextLink } from "../ui/layout/TextLink";

/**
 * What Open Compliance is and what its interface is built on, with the design system's license and link.
 * The visible Close button is the only control named Close: the header has no close button of its own.
 * Astryx still closes an info dialog on Escape and on a click outside it.
 * The version is the server's release, asked for once when the dialog first opens. An administrator also sees
 * the newest release, when it is newer, with a link to its release notes.
 */
export default function AboutDialog({
  isOpen = true,
  newerRelease,
  onClose,
}: {
  isOpen?: boolean;
  newerRelease?: NewerRelease;
  onClose: () => void;
}) {
  const { t } = useTranslation("shell-home");
  const release = useQuery({ ...releaseQuery, enabled: isOpen });
  const version = release.data !== undefined
    ? releaseLabel(release.data)
    : release.isError ? t("setup.notAvailable") : t("about.checking");
  return (
    <InfoDialog isOpen={isOpen} title={t("about.title")} closeLabel={t("about.close")} hasHeaderClose={false} onClose={onClose}>
      <ContentStack as="section" aria-labelledby="about-open-compliance">
        <TightStack>
          <Heading level={3} id="about-open-compliance">{t("nav.openCompliance")}</Heading>
          <Text as="p" color="secondary">
            {t("about.description")}
          </Text>
        </TightStack>
        <Facts
          placement="peek"
          items={[
            { label: t("about.version"), value: version },
            ...(newerRelease
              ? [{
                  label: t("about.newest"),
                  value: (
                    <TextLink href={newerRelease.notesUrl} isExternalLink>
                      {t("about.releaseNotes", { version: newerRelease.version })}
                    </TextLink>
                  ),
                }]
              : []),
            { label: t("about.license"), value: OPEN_COMPLIANCE_LICENSE.license },
            {
              label: t("about.text"),
              value: (
                <TextLink href={OPEN_COMPLIANCE_LICENSE.licenseText} isExternalLink>
                  {t("about.licenseLink")}
                </TextLink>
              ),
            },
          ]}
        />
      </ContentStack>
      <ContentStack as="section" aria-labelledby="about-design-system">
        <TightStack>
          <Heading level={3} id="about-design-system">
            {t("about.built", { name: ASTRYX_CREDIT.name })}
          </Heading>
          <Text as="p" color="secondary">
            <Trans ns="shell-home" t={t} i18nKey="about.credit"
              components={{ credit: <TextLink href={ASTRYX_CREDIT.homepage} isExternalLink>{ASTRYX_CREDIT.name}</TextLink> }}
              values={{ author: ASTRYX_CREDIT.author }}
            />
          </Text>
        </TightStack>
        <Facts
          placement="peek"
          items={[
            {
              label: t("about.packages"),
              value: (
                <InlineRow>
                  {ASTRYX_CREDIT.packages.map((name) => <MachineText key={name}>{name}</MachineText>)}
                </InlineRow>
              ),
            },
            { label: t("about.license"), value: ASTRYX_CREDIT.license },
            {
              label: t("about.text"),
              value: (
                <TextLink href={ASTRYX_CREDIT.licenseText} isExternalLink>
                  {t("about.creditLicense", { name: ASTRYX_CREDIT.name })}
                </TextLink>
              ),
            },
          ]}
        />
      </ContentStack>
    </InfoDialog>
  );
}
