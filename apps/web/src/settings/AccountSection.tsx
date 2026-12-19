import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatNumber, languageNames, matchingBrowserLanguage, resolveLanguage } from "../i18n";
import { DateText } from "../ui/DateText";
import { InlineRow, Page, PageFailure, SettingRow, SettingRows } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { LanguagePicker } from "./LanguagePicker";
import { useSessionNames } from "../workspace-session/sessionNames";
import { languageMember, languageQuery, type LanguageScope } from "./language";
import MyNameDialog from "./MyNameDialog";
import { Passkeys } from "./Passkeys";
import { PasswordRow } from "./PasswordRow";

/** The member's own name, which they set themselves: a member an operator created on the host starts without one. */
function NameRow({ access, isManaged }: { access: WorkspaceAccess; isManaged: boolean }) {
  const { t } = useTranslation("workspace-admin");
  const { displayName } = useSessionNames(access);
  const [naming, setNaming] = useState(false);
  return (
    <>
      <SettingRow
        label={t("settings.name")}
        description={isManaged ? t("settings.nameFromDirectory") : undefined}
        value={(
          <InlineRow justify="end">
            {displayName ? <Text>{displayName}</Text> : <Text color="secondary">{t("members.unnamed")}</Text>}
            {!isManaged && (
              <Button label={displayName ? t("settings.rename") : t("settings.addYourName")} variant="secondary" onClick={() => setNaming(true)} />
            )}
          </InlineRow>
        )}
      />
      {!isManaged && <MyNameDialog access={access} name={displayName ?? ""} isOpen={naming} onClose={() => setNaming(false)} />}
    </>
  );
}

export default function AccountSection({ access }: { access: LanguageScope }) {
  const { t } = useTranslation();
  const { data, isError, isFetching, refetch } = useQuery(languageQuery(access));
  const member = languageMember(access);
  const local = !member;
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
          {member && data && <NameRow access={member} isManaged={data.nameManagedByDirectory} />}
          {/* A session embedded in another site is not the member's own, and only their own sets a password. */}
          {member && !member.embeddedOrigin && <PasswordRow access={member} />}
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
      {/* As with the password, only the member's own session adds or removes a passkey. */}
      {(data || !isError) && member && !member.embeddedOrigin && <Passkeys access={member} />}
    </Page>
  );
}
