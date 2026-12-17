import { Shield } from "lucide-react";
import { useTranslation } from "react-i18next";
import { PublicCard, PublicCardGrid } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { WrittenText } from "../../ui/WrittenText";
import { PUBLIC_SECTIONS } from "./sections";
import type { TrustCenterCommitment } from "./types";

/**
 * What the organisation says about how it protects data, one card each, as Probo's portal shows its security
 * commitments. The organisation writes them; the page states them and confirms nothing, so the icon is a plain
 * shield and never a check mark.
 */
export function PublicCommitmentsSection({ commitments }: { commitments: readonly TrustCenterCommitment[] }) {
  const { t } = useTranslation("trust-visitor");
  return (
    <Region title={t("commitments.title")} headingId={PUBLIC_SECTIONS.security} level={2}>
      <PublicCardGrid aria-label={t("commitments.title")}>
        {commitments.map((commitment, index) => (
          <PublicCard
            key={`${index}:${commitment.title}`}
            icon={<Shield size={18} />}
            title={<bdi>{commitment.title}</bdi>}
          >
            <WrittenText color="secondary">{commitment.description}</WrittenText>
          </PublicCard>
        ))}
      </PublicCardGrid>
    </Region>
  );
}
