import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatNumber, languageNames, matchingBrowserLanguage } from "../i18n";
import { DateText } from "../ui/DateText";
import { Page, PageFailure, SettingRow, SettingRows } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { LanguagePicker } from "./LanguagePicker";
import { languageQuery } from "./language";

export default function AccountSection({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation();
  const { data, isError, isFetching, refetch } = useQuery(languageQuery(access));
  const browser = matchingBrowserLanguage();
  const source = data?.language === "auto"
    ? t(browser ? "account.browser" : "account.workspace", { language: languageNames[browser ?? data.workspaceDefault] })
    : undefined;
  return (
    <Page type="settings">
      {isError && (
        <PageFailure
          kind={data ? "refresh" : "load"}
          title={t(data ? "account.refreshError" : "account.loadError")}
          action={<Button label={t("account.retry")} variant="secondary" isLoading={isFetching} onClick={() => void refetch()} />}
        />
      )}
      {(data || !isError) && (
        <SettingRows aria-label={t("settings.sections.account")}>
          <SettingRow
            label={t("account.language")}
            description={t("account.scope")}
            value={data
              ? <LanguagePicker access={access} target="account" value={data.language} />
              : <InlineTextSkeleton label={t("account.loading")} />}
          />
          <SettingRow
            label={t("account.preview")}
            description={source}
            value={
              <Text aria-live="polite">
                <DateText value={new Date().toISOString()} /> · {formatNumber(12345.67)}
              </Text>
            }
          />
        </SettingRows>
      )}
    </Page>
  );
}
