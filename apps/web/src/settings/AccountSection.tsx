import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { Languages } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { browserLanguage, formatDate, formatNumber, languagePreference, selectLanguage } from "../i18n";
import { Page, SettingRow, SettingRows } from "../ui/layout";

const names = { en: "English", tr: "Türkçe" };

export default function AccountSection() {
  const { t } = useTranslation();
  const [saved, setSaved] = useState(true);
  return (
    <Page type="settings">
      <SettingRows aria-label={t("account.title")}>
        <SettingRow
          label={t("account.language")}
          description={saved ? t("account.local") : t("account.temporary")}
          value={
            <Selector
              label={t("account.language")}
              isLabelHidden
              startIcon={<Languages size={16} aria-hidden />}
              value={languagePreference()}
              options={[
                { value: "auto", label: t("account.auto", { language: names[browserLanguage()] }) },
                { value: "en", label: names.en },
                { value: "tr", label: names.tr },
              ]}
              onChange={(value) => {
                if (value === "auto" || value === "en" || value === "tr") setSaved(selectLanguage(value));
              }}
            />
          }
        />
        <SettingRow label={t("account.preview")} value={
          <Text aria-live="polite">
            {formatDate(new Date(), { dateStyle: "long" })} · {formatNumber(12345.67)}
          </Text>
        } />
      </SettingRows>
    </Page>
  );
}
