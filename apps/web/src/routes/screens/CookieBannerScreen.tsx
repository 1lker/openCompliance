import { Button } from "@astryxdesign/core/Button";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { useCookieDashboard, usePublishCookieBanner } from "../../cookie-banner/queries";
import type { BannerDraft, BannerSettings } from "../../cookie-banner/transport";
import { languageNames, loadLanguage } from "../../i18n";
import { formatInlineCount } from "../../i18n/privacy";
import { ApiError } from "../../shared/apiError";
import { DateText } from "../../ui/DateText";
import { Identifier } from "../../ui/Identifier";
import { MissingNote, useMissingInput, type MissingInput } from "../../ui/forms/useMissingInput";
import { useActionToast } from "../../ui/feedback";
import {
  EmptyState, ListRow, Page, PageFailure, Rows, SettingCode, SettingRow, SettingRows, SettingsGroup, ViewTabs,
} from "../../ui/layout";
import { ToggleRow } from "../../ui/layout/SettingRow";
import { useUnsavedText } from "../../ui/overlay/useUnsavedText";
import { Notice } from "../../ui/states/Notice";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { viewSearchForLocation, workspaceHref } from "../paths";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

const categories = ["preferences", "analytics", "marketing"];
// The public cookie embed supports a separate set of visitor languages.
const languages = ["en", "tr"] as const;

export default function CookieBannerScreen() {
  const { access, overview, sessionKey, verifyingNavigation } = useWorkspaceRoute();
  if (access?.role !== "operator" || access.workspaceId === "demo") {
    return <OverviewFallback overview={overview} />;
  }
  return verifyingNavigation ? <WorkspacePending view="cookie-banner" /> : <Cookies key={sessionKey} access={access} />;
}

function Cookies({ access }: { access: WorkspaceAccess }) {
  const { t, i18n } = useTranslation("privacy");
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const tab = new URLSearchParams(search).get("tab") ?? "banner";
  const { data, isError, isFetching, refetch } = useCookieDashboard(access);
  const { mutate, isPending: busy } = usePublishCookieBanner(access);
  const [draft, setDraft] = useState<BannerDraft>();
  const [error, setError] = useState<"conflict" | "saveError">();
  const toast = useActionToast();
  const notice = data?.notice;
  const version = notice?.version ?? 0;
  const defaults = (language: string) => ({
    language,
    title: t("cookies.defaultTitle", { lng: language }),
    message: t("cookies.defaultMessage", { lng: language }),
  });
  const saved: BannerSettings = notice?.settings ?? {
    origin: "", categories: ["analytics"], texts: [defaults(languages.find(language => language === i18n.language) ?? "en")],
  };
  const settings = draft?.settings ?? saved;
  const unsaved = useUnsavedText(JSON.stringify(settings) !== JSON.stringify(saved), t("cookies.name"), {
    isSaving: busy,
    // The tabs of this page keep what was typed.
    isKept: ({ current, next }) => current.pathname === next.pathname,
  });
  const update = (patch: Partial<BannerSettings>) => {
    setError(undefined);
    setDraft({ version: draft?.version ?? version, settings: { ...settings, ...patch } });
  };
  // The default texts are in the visitor's language, which may not be the one this operator reads.
  useEffect(() => {
    for (const language of languages) loadLanguage(language).catch(() => undefined);
  }, []);
  /** Adds a visitor language with its default text, on top of whatever was typed while its words loaded. */
  function addLanguage(language: typeof languages[number]) {
    loadLanguage(language).then(() => {
      setError(undefined);
      setDraft(current => {
        const base = current?.settings ?? settings;
        if (base.texts.some(item => item.language === language)) return current;
        const texts = [...base.texts, defaults(language)].sort((a, b) => a.language.localeCompare(b.language));
        return { version: current?.version ?? version, settings: { ...base, texts } };
      });
    }, () => toast.failed(t("shell-home:languageFailed", { language: languageNames[language] })));
  }
  const refresh = <Button variant="secondary" label={t("cookies.refresh")} isDisabled={isFetching || busy}
    onClick={() => { setError(undefined); void refetch(); }} />;
  function missingField(): MissingInput<string> | null {
    const { origin, texts, categories } = settings;
    if (!/^https:\/\/[^/?#@\s]+$/.test(origin) || !URL.canParse(origin) || new URL(origin).origin !== origin) {
      return ["origin", t("cookies.originInvalid")];
    }
    if (!categories.length) return ["categories", t("cookies.categoryRequired")];
    if (!texts.length) return ["languages", t("cookies.languageRequired")];
    for (const item of texts) {
      if (!item.title.trim()) return [`${item.language}.title`, t("common:field.fillIn", { name: t("cookies.title") })];
      if (!item.message.trim()) return [`${item.language}.message`, t("common:field.fillIn", { name: t("cookies.message") })];
    }
    return null;
  }
  const { showMissing, missingStatus } = useMissingInput(missingField());
  function publish() {
    if (showMissing) {
      setError(undefined);
      showMissing();
      requestAnimationFrame(() => document
        .querySelector<HTMLElement>('[role="main"] :is([aria-invalid="true"], [data-oc-missing-note])')?.focus());
      return;
    }
    setError(undefined);
    mutate({ settings, version: draft?.version ?? version }, {
      onSuccess: () => {
        setDraft(undefined);
        toast.done(t("cookies.published"));
      },
      onError: failure => {
        if (failure instanceof ApiError && failure.status === 409) setError("conflict");
        else setError("saveError");
      },
    });
  }

  if (isError && !data) return (
    <Page type="settings" title={t("cookies.name")}>
      <PageFailure kind="load" title={t("cookies.error")} isRetrying={isFetching} onRetry={() => void refetch()} />
    </Page>
  );
  if (!data) return <WorkspacePending view="cookie-banner" />;

  const editing = tab !== "scan" && tab !== "records";
  const snippet = notice
    ? `<script defer src="${location.origin}/cookie-banner.js" data-site="${notice.site_key}"></script>`
    : "";
  return (
    <Page
      type="settings"
      title={t("cookies.name")}
      primaryAction={editing && (
        <Button variant="primary" label={t("cookies.publish")} isDisabled={busy || isFetching || (!!notice && !draft)}
          onClick={publish} />
      )}
      secondaryActions={!editing && refresh}
    >
      <ViewTabs
        label={t("cookies.name")}
        level="secondary"
        currentId={editing ? "banner" : tab}
        tabs={["banner", "records", "scan"].map(id => ({
          id, label: t(`cookies.${id}`), href: workspaceHref("cookie-banner", { tab: id }),
        }))}
        onSelect={id => onNavigateSearch(viewSearchForLocation(workspaceHref("cookie-banner"), "?tab=" + id))}
      />
      {unsaved.dialog}
      {isError && <Notice status="error" title={t("cookies.error")} action={refresh} />}
      {tab === "records" ? (
        <SettingsGroup title={t("cookies.records")} description={t("cookies.recent")}>
          {data.decisions.length ? (
            <Rows kind="log">
              {data.decisions.map((row, index) => (
                <ListRow key={index}
                  title={row.accepted.length ? row.accepted.map(key => t(`visitor.${key}`)).join(", ") : t("cookies.only")}
                  meta={t("cookies.record", {
                    version: formatInlineCount(row.version), language: t(`cookies.${row.language}`),
                  })}
                  body={<Identifier value={row.visitor} label={t("cookies.visitor")} />}
                  date={<DateText value={row.recorded_at} withTime />}
                />
              ))}
            </Rows>
          ) : <EmptyState variant="first-use">{t("cookies.emptyRecords")}</EmptyState>}
        </SettingsGroup>
      ) : tab === "scan" ? (
        <SettingsGroup title={t("cookies.scan")} description={t("cookies.scanHelp")}>
          {data.observations.length ? (
            <Rows>
              {data.observations.map(row => (
                <ListRow key={row.name} title={<SettingCode value={row.name} />}
                  meta={t("cookies.found")} date={<DateText value={row.seen_at} withTime />} />
              ))}
            </Rows>
          ) : <EmptyState variant="first-use">{t("cookies.emptyScan")}</EmptyState>}
        </SettingsGroup>
      ) : (
        <>
          {error && <Notice status="error" title={t(`cookies.${error}`)} action={error === "conflict"
            ? <Button variant="secondary" label={t("cookies.refresh")} onClick={() => { setDraft(undefined); setError(undefined); void refetch(); }} />
            : undefined} />}
          {notice && (
            <SettingsGroup title={t("cookies.install")} description={t("cookies.instructions")}
              meta={t("cookies.version", { version: formatInlineCount(version) })}
              actions={<Button variant="secondary" label={t("cookies.copy")} onClick={() => {
                if (!navigator.clipboard) toast.failed(t("cookies.copyFailed"));
                else void navigator.clipboard.writeText(snippet).then(() => toast.done(t("cookies.copied")))
                  .catch(() => toast.failed(t("cookies.copyFailed")));
              }} />}>
              <TextArea label={t("cookies.snippet")} value={snippet} rows={3} isReadOnly />
            </SettingsGroup>
          )}
          <SettingsGroup title={t("cookies.site")} description={notice ? t("cookies.republish") : undefined} asForm>
            <TextInput label={t("cookies.origin")} labelTooltip={t("cookies.originHelp")} placeholder={t("cookies.originPlaceholder")}
              value={settings.origin} isDisabled={busy} status={missingStatus("origin")} onChange={origin => update({ origin: origin.trim().replace(/\/$/, "") })} />
          </SettingsGroup>
          <SettingsGroup title={t("cookies.categories")}>
            <SettingRows aria-label={t("cookies.categories")}>
              <SettingRow label={<Text as="span" type="inherit" weight="semibold">{t("visitor.essential")}</Text>}
                value={t("cookies.required")} />
              {categories.map(name => (
                <ToggleRow key={name} title={t(`visitor.${name}`)} description={t(`cookies.${name}`)}
                  checked={settings.categories.includes(name)} disabled={busy}
                  onChange={checked => update({
                    categories: categories.filter(key => name === key ? checked : settings.categories.includes(key)),
                  })} />
              ))}
            </SettingRows>
            <MissingNote status={missingStatus("categories")} />
          </SettingsGroup>
          <SettingsGroup title={t("cookies.languages")} description={t("cookies.languageHelp")} asForm>
            <MissingNote status={missingStatus("languages")} />
            {languages.map(language => {
              const text = settings.texts.find(item => item.language === language);
              const change = (patch: { title?: string; message?: string }) => update({
                texts: settings.texts.map(item => item.language === language ? { ...item, ...patch } : item),
              });
              return (
                <SettingsGroup key={language} title={t(`cookies.${language}`)} asForm
                  actions={<Switch isLabelHidden label={t(`cookies.${language}`)} value={!!text} isDisabled={busy}
                    onChange={checked => checked
                      ? addLanguage(language)
                      : update({ texts: settings.texts.filter(item => item !== text) })} />}>
                  {text && <>
                    <TextInput label={t("cookies.title")} value={text.title} isDisabled={busy} status={missingStatus(`${language}.title`)}
                      onChange={title => change({ title })} />
                    <TextArea label={t("cookies.message")} value={text.message} rows={3} isDisabled={busy} status={missingStatus(`${language}.message`)}
                      onChange={message => change({ message })} />
                  </>}
                </SettingsGroup>
              );
            })}
          </SettingsGroup>
        </>
      )}
    </Page>
  );
}
