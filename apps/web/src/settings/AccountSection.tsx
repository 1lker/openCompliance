import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { formatNumber, languageNames, matchingBrowserLanguage, resolveLanguage } from "../i18n";
import { DateText } from "../ui/DateText";
import { Page, PageFailure, SettingRow, SettingRows } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { LanguagePicker } from "./LanguagePicker";
import { languageMember, languageQuery, type LanguageScope } from "./language";

export default function AccountSection({ access }: { access: LanguageScope }) {
  const { t } = useTranslation();
  const { data, isError, isFetching, refetch } = useQuery(languageQuery(access));
  const local = !languageMember(access);
  const browser = matchingBrowserLanguage();
  const language = data && languageNames[resolveLanguage(data.language, data.workspaceDefault)];
  const source = browser ? t("account.browser", { language })
    : local ? language : t("account.workspace", { language });
  const description = local ? t(data?.temporary ? "account.temporary" : "account.local") : t("account.scope");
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
            keepValueWhole
            label={t("account.language")}
            description={description}
            value={data
              ? <LanguagePicker access={access} target="account" value={data.language} />
              : <InlineTextSkeleton label={t("account.loading")} />}
          />
          <SettingRow
            label={t("account.preview")}
            description={data?.language === "auto" ? source : undefined}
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
