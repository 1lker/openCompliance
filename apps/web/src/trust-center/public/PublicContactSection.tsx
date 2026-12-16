import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { DividerRows } from "../../ui/layout";
import { Region } from "../../ui/Region";
import type { PublicTrustCenter } from "./types";

/** Where visitors write with questions, the privacy notice, and the organization's own links. */
export function PublicContactSection({ data }: { data: PublicTrustCenter }) {
  const { t } = useTranslation("trust-center");
  if (!data.contactEmail && !data.privacyUrl && data.links.length === 0) return null;
  return (
    <Region title={t("contact.title")} level={2}>
      <DividerRows as="ul" aria-label={t("contact.title")}>
        {data.contactEmail && (
          <Link href={`mailto:${data.contactEmail}`}><bdi>{data.contactEmail}</bdi></Link>
        )}
        {data.privacyUrl && (
          <Link href={data.privacyUrl} target="_blank" rel="noopener noreferrer">{t("contact.privacy")}</Link>
        )}
        {data.links.map((link, index) => (
          <Link key={`${index}:${link.url}`} href={link.url} target="_blank" rel="noopener noreferrer">
            <bdi>{link.label}</bdi>
          </Link>
        ))}
      </DividerRows>
    </Region>
  );
}
