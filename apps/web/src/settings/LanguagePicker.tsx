import { Selector, SelectorOption, type SelectorOptionData } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { Languages } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { isLanguage, languages, languageNames, loadLanguage, resolveLanguage } from "../i18n";
import { isExampleReadOnlyError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { SettingRow } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { languageMember, languageQuery, useSaveLanguage, type LanguageScope, type LanguageSettings } from "./language";
import { useWorkspaceRead } from "./workspaceReads";

function nativeLabel({ value, label }: SelectorOptionData) {
  return <bdi lang={value === "auto" ? undefined : value}>{label}</bdi>;
}

export function LanguagePicker({ access, target, value }: {
  access: LanguageScope;
  target: "account" | "workspace";
  value: string;
}) {
  const { t, i18n } = useTranslation();
  const toast = useActionToast();
  const save = useSaveLanguage(access);
  const account = target === "account";
  const names = new Intl.DisplayNames(i18n.language, { type: "language" });
  const options: SelectorOptionData[] = languages.map((code) => {
    const label = languageNames[code];
    const translated = names.of(code);
    const sameName = translated?.localeCompare(label, i18n.language, { sensitivity: "accent" }) === 0;
    return { value: code, label, description: sameName ? undefined : translated };
  });
  if (account) {
    options.unshift({ value: "auto", label: t("account.automatic"), description: t("account.follow") });
  }

  return (
    <Selector
      label={t(account ? "account.language" : "workspaceLanguage.label")}
      isLabelHidden
      presentation="adaptive"
      startIcon={<Languages size={16} aria-hidden />}
      value={value}
      placeholder={t("account.unavailable")}
      options={options}
      renderValue={nativeLabel}
      renderOption={(option) => <SelectorOption label={nativeLabel(option)} description={option.description} />}
      isLoading={save.isPending}
      isReadOnly={save.isPending}
      onChange={(language) => {
        if (save.isPending || value === language) return;
        const feedback = {
          onSuccess: (saved: LanguageSettings) => {
            if (!languageMember(access)) return;
            const lng = resolveLanguage(saved.language, saved.workspaceDefault);
            const say = (language: string) => {
              toast.done(t(account ? "account.saved" : "workspaceLanguage.saved", { lng: language }));
            };
            loadLanguage(lng).then(() => say(lng), () => say(i18n.language));
          },
          onError: (error: Error) => {
            if (!isExampleReadOnlyError(error)) toast.failed(t(account ? "account.saveError" : "workspaceLanguage.saveError"));
          },
        };
        if (account && (language === "auto" || isLanguage(language))) {
          save.mutate({ target, language }, feedback);
        } else if (target === "workspace" && isLanguage(language)) {
          save.mutate({ target, language }, feedback);
        }
      }}
    />
  );
}

export function WorkspaceLanguageRow({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation();
  const query = useQuery(languageQuery(access));
  useWorkspaceRead("language", {
    failed: query.isError,
    hasResult: !!query.data,
    isRetrying: query.isFetching,
    retry: () => void query.refetch(),
  });
  return (
    <SettingRow
      keepValueWhole
      label={t("workspaceLanguage.label")}
      labelTooltip={t("workspaceLanguage.hint")}
      value={query.data
        ? <LanguagePicker access={access} target="workspace" value={query.data.workspaceDefault} />
        : query.isPending
          ? <InlineTextSkeleton label={t("workspaceLanguage.loading")} />
          : <Text color="secondary">{t("workspaceLanguage.unavailable")}</Text>}
    />
  );
}
