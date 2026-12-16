import { Button } from "@astryxdesign/core/Button";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";

export function RetryButton({ onClick, isLoading }: { onClick: () => void; isLoading?: boolean }) {
  const { t } = useTranslation("privacy");
  return <Button label={t("actions.retry")} variant="secondary" isLoading={isLoading} onClick={onClick} />;
}

export function LastLoaded({ value }: { value: string }) {
  const { t } = useTranslation("privacy");
  return <Trans t={t} i18nKey="actions.loadedAt" components={{ date: <DateText value={value} withTime /> }} />;
}
