import { Banner } from "@astryxdesign/core/Banner";
import { useTranslation } from "react-i18next";
import { guide, GuideLinks } from "../ui/GuideLinks";

/** Turns on saved credentials on a server that runs without an encryption secret. */
const STORAGE_GUIDE = guide("install", "add-storage-to-a-server-you-already-have");

/**
 * Says before a key is fetched or pasted that this server cannot keep one, and where the way to turn that on is.
 * It stands first in a form that saves a key.
 */
export function NoEncryptionSecretBanner() {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Banner
      status="warning"
      title={t("connectors.theServerHasNoEncryptionSecretSo")}
      endContent={<GuideLinks guide={STORAGE_GUIDE} label={t("connectors.howToTurnItOn")} />}
    />
  );
}
