import { useTranslation } from "react-i18next";
import { ArrowUpRight, Link2 } from "lucide-react";
import { PublicLinkGrid, PublicLinkTile, PublicSection } from "../../ui/layout";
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
    <PublicSection id={PUBLIC_SECTIONS.links} title={t("links.title")} icon={<Link2 size={18} />}>
      <PublicLinkGrid aria-label={t("links.title")}>
        {data.links.map((link, index) => (
          <PublicLinkTile key={`${index}:${link.url}`} href={link.url} icon={<ArrowUpRight size={16} />}>
            <bdi>{link.label}</bdi>
          </PublicLinkTile>
        ))}
      </PublicLinkGrid>
    </PublicSection>
  );
}
