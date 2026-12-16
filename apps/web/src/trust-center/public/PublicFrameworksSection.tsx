import { Trans, useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { DividerRows, InlineFact, InlineFacts, ItemLines } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { FrameworkStatusText } from "../TrustStatus";
import type { PublicFramework } from "./types";

/**
 * Public list of the frameworks this organization runs its compliance program against, each with
 * the status it states and the published document that proves it.
 */
export function PublicFrameworksSection({ frameworks }: { frameworks: readonly PublicFramework[] }) {
  const { t } = useTranslation("trust-center");
  return (
    <Region
      title={t("framework.title")}
      level={2}
      description={t("visitor.standards")}
    >
      <DividerRows as="ul" aria-label={t("framework.title")}>
        {frameworks.map((framework, index) => (
          <ItemLines
            key={`${index}:${framework.name}`}
            lead={<Text><bdi>{framework.name}</bdi></Text>}
            supporting={framework.status || framework.certificate ? (
              <InlineFacts>
                {framework.status && <InlineFact><FrameworkStatusText state={framework.status} /></InlineFact>}
                {framework.certificate && (
                  <InlineFact>
                    {framework.certificate.downloadPath ? (
                      <Link href={framework.certificate.downloadPath} aria-label={t("downloadTitle", { title: framework.certificate.title })}>
                        <bdi>{framework.certificate.title}</bdi>
                      </Link>
                    ) : (
                      <Trans t={t} i18nKey="visitor.onRequest" components={{ title: <bdi>{framework.certificate.title}</bdi> }} />
                    )}
                  </InlineFact>
                )}
              </InlineFacts>
            ) : undefined}
          />
        ))}
      </DividerRows>
    </Region>
  );
}
