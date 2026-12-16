import { useTranslation } from "react-i18next";
import { PendingBox, RecordSkeletonBody } from "../../ui/states/PageSkeleton";

/** Companion skeleton preserving the public Trust Center's header, facts strip, and document list layout. */
export function PublicTrustCenterSkeleton() {
  const { t } = useTranslation("trust-center");
  return (
    <PendingBox label={t("loading")}>
      <RecordSkeletonBody />
    </PendingBox>
  );
}
