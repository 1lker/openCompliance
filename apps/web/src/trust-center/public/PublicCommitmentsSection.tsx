import { useTranslation } from "react-i18next";
import { ShieldCheck } from "lucide-react";
import { PublicCard, PublicCardGrid, PublicCardGroup, PublicCardGroups, PublicSection } from "../../ui/layout";
import { WrittenText } from "../../ui/WrittenText";
import { COMMITMENT_ICONS } from "./commitmentIcons";
import { PUBLIC_SECTIONS } from "./sections";
import type { TrustCenterCommitment } from "./types";

type Group = { title: string | null; items: TrustCenterCommitment[] };

/**
 * Commitments that name the same group share one heading, at the place of the group's first one; inside it the
 * operator's order is kept. Those without a group that follow a grouped one are headed "Other", so they do not read as
 * part of the group above them.
 */
function grouped(commitments: readonly TrustCenterCommitment[]): Group[] {
  const groups: Group[] = [];
  for (const commitment of commitments) {
    const title = commitment.group ?? null;
    const group = groups.find((entry) => entry.title === title);
    if (group) group.items.push(commitment);
    else groups.push({ title, items: [commitment] });
  }
  return groups;
}

/**
 * What the organisation says about how it protects data, one card each under the heading of its group, as Probo's
 * portal shows its security commitments. The organisation writes them; the page states them and confirms nothing,
 * so no card carries a check mark.
 */
export function PublicCommitmentsSection({ commitments }: { commitments: readonly TrustCenterCommitment[] }) {
  const { t } = useTranslation("trust-visitor");
  return (
    <PublicSection id={PUBLIC_SECTIONS.security} title={t("commitments.title")} icon={<ShieldCheck size={18} />}>
      <PublicCardGroups>
      {grouped(commitments).map((group, at) => (
        <PublicCardGroup
          key={`${at}:${group.title ?? ""}`}
          title={group.title ? <bdi>{group.title}</bdi> : at > 0 ? t("commitments.other") : undefined}
        >
          <PublicCardGrid aria-label={group.title ?? (at > 0 ? t("commitments.other") : t("commitments.title"))}>
            {group.items.map((commitment, index) => {
              const Icon = COMMITMENT_ICONS[commitment.icon ?? "shield"];
              return (
                <PublicCard
                  key={`${index}:${commitment.title}`}
                  icon={<Icon size={18} />}
                  label={commitment.label ? <bdi>{commitment.label}</bdi> : undefined}
                  title={<bdi>{commitment.title}</bdi>}
                >
                  <WrittenText color="secondary">{commitment.description}</WrittenText>
                </PublicCard>
              );
            })}
          </PublicCardGrid>
        </PublicCardGroup>
      ))}
      </PublicCardGroups>
    </PublicSection>
  );
}
