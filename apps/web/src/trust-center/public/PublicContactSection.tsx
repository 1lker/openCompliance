import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { DividerRows, PublicPanel } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { PUBLIC_SECTIONS } from "./sections";
import type { PublicTrustCenter } from "./types";

/**
 * The organization's own links. Where visitors write with questions and the privacy notice stand in the page's intro,
 * beside the title.
 */
export function PublicContactSection({ data }: { data: PublicTrustCenter }) {
  const { t } = useTranslation("trust-visitor");
  if (data.links.length === 0) return null;
  return (
    <Region title={t("links.title")} headingId={PUBLIC_SECTIONS.links} level={2}>
      <PublicPanel>
        <DividerRows as="ul" aria-label={t("links.title")}>
          {data.links.map((link, index) => (
            <Link key={`${index}:${link.url}`} href={link.url} target="_blank" rel="noopener noreferrer">
              <bdi>{link.label}</bdi>
            </Link>
          ))}
        </DividerRows>
      </PublicPanel>
    </Region>
  );
}
