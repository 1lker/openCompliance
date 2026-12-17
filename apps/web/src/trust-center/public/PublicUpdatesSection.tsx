import { Button } from "@astryxdesign/core/Button";
import { useTranslation } from "react-i18next";
import { EmptyState, PublicPanel, Region } from "../../ui/layout";
import { PUBLIC_SECTIONS } from "./sections";
import { UpdateTimeline } from "../UpdateTimeline";
import type { TrustCenterUpdate } from "../types";

export function PublicUpdatesSection({
  updates,
  onSubscribe,
}: {
  updates: readonly TrustCenterUpdate[];
  onSubscribe?: () => void;
}) {
  const { t } = useTranslation("trust-visitor");
  if (!updates.length && !onSubscribe) return null;

  return (
    <Region
      title={t("updates.title")}
      headingId={PUBLIC_SECTIONS.updates}
      actions={onSubscribe && (
        <Button label={t("updates.subscribe")} variant="secondary" onClick={onSubscribe} />
      )}
    >
      {updates.length === 0 ? (
        <EmptyState placement="region" variant="first-use">{t("updates.empty")}</EmptyState>
      ) : (
        <PublicPanel><UpdateTimeline updates={updates} label={t("updates.title")} /></PublicPanel>
      )}
    </Region>
  );
}
