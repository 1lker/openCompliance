import { useTranslation } from "react-i18next";
/** " through the API token <name>" after an upload a token made; nothing after a member's. */
export function ThroughApiToken({ name }: { name: string | undefined }) {
  const { t } = useTranslation("evidence-connectors");
  return name ? <> {t("evidence.throughTheAPIToken")} <bdi>{name}</bdi></> : null;
}
