import { Trans, useTranslation } from "react-i18next";
import { BadgeCheck } from "lucide-react";
import { PublicFileLink, PublicFrameworkTile, PublicSection, PublicTileGrid, TextLink } from "../../ui/layout";
import { MarkEmblem } from "../../ui/marks/Mark";
import { FrameworkStatusText } from "../TrustStatus";
import { PUBLIC_SECTIONS } from "./sections";
import type { PublicFramework } from "./types";
import { usePublicDownload } from "./usePublicDownload";

/**
 * Public tiles of the frameworks this organization runs its compliance program against, each with its emblem, the
 * status it states and the published document that proves it: a link that downloads it, or asks for it.
 */
export function PublicFrameworksSection({ frameworks, onRequestAccess }: {
  frameworks: readonly PublicFramework[];
  /** Opens the access form with a document chosen. */
  onRequestAccess: (documentIds: readonly string[]) => void;
}) {
  const { t } = useTranslation("trust-center");
  const download = usePublicDownload();
  return (
    <PublicSection
      id={PUBLIC_SECTIONS.frameworks}
      title={t("framework.title")}
      icon={<BadgeCheck size={18} />}
      description={t("visitor.standards")}
    >
      <PublicTileGrid aria-label={t("framework.title")}>
        {frameworks.map(({ certificate, ...framework }, index) => (
          <PublicFrameworkTile
            key={`${index}:${framework.name}`}
            emblem={<MarkEmblem kind="framework" id={framework.mark} />}
            name={<bdi>{framework.name}</bdi>}
            status={framework.status ? <FrameworkStatusText state={framework.status} /> : undefined}
            proof={certificate ? (
              certificate.downloadPath ? (
                <PublicFileLink
                  href={certificate.downloadPath}
                  onFetch={(href) => download(href, certificate.title)}
                  aria-label={t("downloadTitle", { title: certificate.title })}
                >
                  <bdi>{certificate.title}</bdi>
                </PublicFileLink>
              ) : (
                <Trans
                  t={t}
                  i18nKey="visitor.onRequest"
                  components={{
                    title: (
                      <TextLink
                        as="button"
                        aria-label={t("visitor.requestDocument", { title: certificate.title })}
                        onClick={() => onRequestAccess([certificate.id])}
                      >
                        <bdi>{certificate.title}</bdi>
                      </TextLink>
                    ),
                  }}
                />
              )
            ) : undefined}
          />
        ))}
      </PublicTileGrid>
    </PublicSection>
  );
}
