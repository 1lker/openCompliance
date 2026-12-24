import { Banner } from "@astryxdesign/core/Banner";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { guide } from "../ui/GuideLinks";
import { InlineRow, TextLink, TightStack } from "../ui/layout";

/** Where the guides say how to give the server an address other people can open. */
const HTTPS_GUIDE = guide("self-hosting", "run-shared-deployments-over-https");

/** Addresses that always mean the reader's own computer. */
const LOOPBACK_HOSTS: readonly string[] = ["localhost", "127.0.0.1", "[::1]"];

/** Whether this page was opened at an address only this computer can open. */
export function isLocalAddress(): boolean {
  return LOOPBACK_HOSTS.includes(window.location.hostname);
}

/** Says, beside a link to send to someone, that the link opens only on the computer the server runs on. */
export function LocalAddressBanner() {
  const { t } = useTranslation("workspace-admin");
  const { t: shell } = useTranslation("shell-home");
  if (!isLocalAddress()) return null;
  return (
    <Banner
      status="warning"
      title={t("members.localAddress")}
      description={(
        <TightStack>
          <Text type="supporting">{t("members.localAddressHint")}</Text>
          <InlineRow>
            <TextLink href={HTTPS_GUIDE.site} type="supporting" isExternalLink>{t("members.localAddressGuide")}</TextLink>
            <TextLink href={HTTPS_GUIDE.source} type="supporting" isExternalLink>{shell("states.guideOnGitHub")}</TextLink>
          </InlineRow>
        </TightStack>
      )}
    />
  );
}
