import { Button } from "@astryxdesign/core/Button";
import { Switch } from "@astryxdesign/core/Switch";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { components } from "../../generated/schema";
import { DateText } from "../../ui/DateText";
import { Identifier } from "../../ui/Identifier";
import { useActionToast } from "../../ui/feedback";
import {
  EmptyState, ListRow, Page, Rows, SettingCode, SettingRow, SettingRows, SettingsGroup, ViewTabs,
} from "../../ui/layout";
import { Notice } from "../../ui/states/Notice";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { viewSearchForLocation, workspaceHref } from "../paths";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

type Dashboard = components["schemas"]["CookieDashboard"];
type Settings = components["schemas"]["BannerSettings"];
const api = "/api/cookie-banner";
const categories = ["preferences", "analytics", "marketing"];
const languages = ["en", "tr"];

export default function CookieBannerScreen() {
  const { access, overview, sessionKey, verifyingNavigation } = useWorkspaceRoute();
  if (access?.role !== "operator" || access.workspaceId === "demo") {
    return <OverviewFallback overview={overview} />;
  }
  return verifyingNavigation ? <WorkspacePending view="cookie-banner" /> : <Cookies key={sessionKey} />;
}

function Cookies() {
  const { t, i18n } = useTranslation();
  const { search, onNavigateSearch, sessionKey, access } = useWorkspaceRoute();
  const scope = { "x-workspace-id": access?.workspaceId ?? "" };
  const tab = new URLSearchParams(search).get("tab") ?? "banner";
  const { data, isError, isFetching, refetch } = useQuery<Dashboard>({
    queryKey: ["cookie-banner", sessionKey],
    queryFn: async ({ signal }) => {
      const result = await fetch(api, { headers: scope, signal, cache: "no-store" });
      if (!result.ok) throw new Error(String(result.status));
      return result.json();
    },
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
  });
  const [draft, setDraft] = useState<{ version: number; settings: Settings }>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const toast = useActionToast();
  const notice = data?.notice;
  const version = notice?.version ?? 0;
  const defaults = (language: string) => ({
    language,
    title: t("cookies.defaultTitle", { lng: language }),
    message: t("cookies.defaultMessage", { lng: language }),
  });
  const settings = draft?.settings ?? notice?.settings ?? {
    origin: "", categories: ["analytics"], texts: [defaults(i18n.language)],
  };
  const update = (patch: Partial<Settings>) => {
    setError("");
    setDraft({ version: draft?.version ?? version, settings: { ...settings, ...patch } });
  };
  const refresh = <Button variant="secondary" label={t("cookies.refresh")} isDisabled={isFetching || busy}
    onClick={() => { setError(""); void refetch(); }} />;
  async function publish() {
    const { origin, texts, categories } = settings;
    if (!/^https:\/\/[^/?#@\s]+$/.test(origin) || !URL.canParse(origin) || new URL(origin).origin !== origin
      || !categories.length || !texts.length || texts.some(item => !item.title.trim() || !item.message.trim())) {
      setError(t("cookies.invalid"));
      return;
    }
    setBusy(true);
    setError("");
    try {
      const response = await fetch(api, {
        method: "PUT",
        headers: { ...scope, "Content-Type": "application/json" },
        body: JSON.stringify({ settings, version: draft?.version ?? version }),
      });
      if (response.status === 409) {
        setError(t("cookies.conflict"));
        return;
      }
      if (!response.ok) throw new Error(String(response.status));
      setDraft(undefined);
      await refetch();
      toast.done(t("cookies.published"));
    } catch {
      setError(t("cookies.saveError"));
    } finally {
      setBusy(false);
    }
  }

  if (isError) return (
    <Page type="settings" title={t("cookies.name")}>
      <Notice status="error" title={t("cookies.error")} action={refresh} />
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
          onClick={() => void publish()} />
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
      {tab === "records" ? (
        <SettingsGroup title={t("cookies.records")} description={t("cookies.recent")}>
          {data.decisions.length ? (
            <Rows kind="log">
              {data.decisions.map((row, index) => (
                <ListRow key={index}
                  title={row.accepted.length ? row.accepted.map(key => t(`visitor.${key}`)).join(", ") : t("cookies.only")}
                  meta={<>{t("cookies.version", { version: row.version })} · {t(`cookies.${row.language}`)}</>}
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
          {error && <Notice status="error" title={error} action={error === t("cookies.conflict")
            ? <Button variant="secondary" label={t("cookies.refresh")} onClick={() => { setDraft(undefined); setError(""); void refetch(); }} />
            : undefined} />}
          {notice && (
            <SettingsGroup title={t("cookies.install")} description={t("cookies.instructions")}
              meta={t("cookies.version", { version })}
              actions={<Button variant="secondary" label={t("cookies.copy")} onClick={() => {
                if (!navigator.clipboard) toast.failed(t("cookies.copyFailed"));
                else void navigator.clipboard.writeText(snippet).then(() => toast.done(t("cookies.copied")))
                  .catch(() => toast.failed(t("cookies.copyFailed")));
              }} />}>
              <TextArea label={t("cookies.snippet")} value={snippet} rows={3} isReadOnly />
            </SettingsGroup>
          )}
          <SettingsGroup title={t("cookies.site")} description={notice ? t("cookies.republish") : undefined} asForm>
            <TextInput label={t("cookies.origin")} description={t("cookies.originHelp")} placeholder="https://example.com"
              value={settings.origin} isDisabled={busy} onChange={origin => update({ origin: origin.trim().replace(/\/$/, "") })} />
          </SettingsGroup>
          <SettingsGroup title={t("cookies.categories")} description={t("cookies.optional")}>
            <SettingRows aria-label={t("cookies.categories")}>
              <SettingRow label={t("visitor.essential")} value={t("cookies.required")} />
              {categories.map(name => (
                <SettingRow key={name} label={t(`visitor.${name}`)} description={t(`cookies.${name}`)}
                  value={<Switch isLabelHidden label={t(`visitor.${name}`)} value={settings.categories.includes(name)}
                    isDisabled={busy} onChange={checked => update({
                      categories: categories.filter(key => name === key ? checked : settings.categories.includes(key)),
                    })} />} />
              ))}
            </SettingRows>
          </SettingsGroup>
          <SettingsGroup title={t("cookies.languages")} description={t("cookies.languageHelp")} asForm>
            {languages.map(language => {
              const text = settings.texts.find(item => item.language === language);
              const change = (patch: { title?: string; message?: string }) => update({
                texts: settings.texts.map(item => item.language === language ? { ...item, ...patch } : item),
              });
              return (
                <SettingsGroup key={language} title={t(`cookies.${language}`)} asForm
                  actions={<Switch isLabelHidden label={t(`cookies.${language}`)} value={!!text} isDisabled={busy}
                    onChange={checked => update({
                      texts: checked ? [...settings.texts, defaults(language)].sort((a, b) => a.language.localeCompare(b.language))
                        : settings.texts.filter(item => item !== text),
                    })} />}>
                  {text && <>
                    <TextInput label={t("cookies.title")} value={text.title} isDisabled={busy}
                      onChange={title => change({ title })} />
                    <TextArea label={t("cookies.message")} value={text.message} rows={3} isDisabled={busy}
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
