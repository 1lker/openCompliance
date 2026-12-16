import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { DateText } from "../ui/DateText";
import { ACCESS_RETURN, type AccessEnded } from "./accessEnded";

/**
 * Why a reviewer cannot sign in any more, and who can give them access again. The engagement is named only
 * when the reviewer could open it; otherwise the sentence stays neutral.
 */
export function AccessEndedBanner({ accessEnded }: { accessEnded: AccessEnded | null }) {
  const { t } = useTranslation();
  if (!accessEnded) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={t("access.title")}
        description={t("access.help")}
      />
    );
  }
  return (
    <Banner
      status="warning"
      role="alert"
      title={accessEnded.engagementTitle
        ? t("access.named", { name: accessEnded.engagementTitle })
        : t("access.title")}
      description={<>
        <Trans i18nKey={`access.${accessEnded.reason}`} components={{ date: <DateText value={accessEnded.endedOn} /> }} />{" "}
        {t(`access.${ACCESS_RETURN[accessEnded.reason]}`, { who: accessEnded.invitedByDisplayName ?? t("access.operator") })}
      </>}
    />
  );
}
