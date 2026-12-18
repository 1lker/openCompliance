import { Trans, useTranslation } from "react-i18next";
import { PublicFrameworkTile, PublicTileGrid, TextLink } from "../../ui/layout";
import { MarkEmblem } from "../../ui/marks/Mark";
import { Region } from "../../ui/Region";
import { FrameworkStatusText } from "../TrustStatus";
import { PUBLIC_SECTIONS } from "./sections";
import type { PublicFramework } from "./types";

/**
 * Public tiles of the frameworks this organization runs its compliance program against, each with its emblem, the
 * status it states and the published document that proves it.
 */
export function PublicFrameworksSection({ frameworks }: { frameworks: readonly PublicFramework[] }) {
  const { t } = useTranslation("trust-center");
  return (
    <Region
      title={t("framework.title")}
      headingId={PUBLIC_SECTIONS.frameworks}
      level={2}
      description={t("visitor.standards")}
      isDescriptionShown
    >
      <PublicTileGrid aria-label={t("framework.title")}>
        {frameworks.map((framework, index) => (
          <PublicFrameworkTile
            key={`${index}:${framework.name}`}
            emblem={<MarkEmblem kind="framework" id={framework.mark} />}
            name={<bdi>{framework.name}</bdi>}
            status={framework.status ? <FrameworkStatusText state={framework.status} /> : undefined}
            proof={framework.certificate ? (
              framework.certificate.downloadPath ? (
                <TextLink href={framework.certificate.downloadPath} aria-label={t("downloadTitle", { title: framework.certificate.title })}>
                  <bdi>{framework.certificate.title}</bdi>
                </TextLink>
              ) : (
                <Trans t={t} i18nKey="visitor.onRequest" components={{ title: <bdi>{framework.certificate.title}</bdi> }} />
              )
            ) : undefined}
          />
        ))}
      </PublicTileGrid>
    </Region>
  );
}
