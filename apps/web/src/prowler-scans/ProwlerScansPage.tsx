import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMemo, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { prowlerScanRecordHref, workspaceHref } from "../routes/paths";
import { ServerCapabilityNotSetUp } from "../server-setup/ServerCapabilityNotSetUp";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import {
  ActionLink,
  Actions,
  ContentStack,
  type FactItem,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  MachineText,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  RowSummary,
  TightStack,
  ViewTabs,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { formatAwsServiceName, formatProwlerCheckTitle } from "./checkLabels";
import { ProwlerExportInstructions } from "./ProwlerExportInstructions";
import { ProwlerImportDrawer } from "./ProwlerImportDrawer";
import {
  accountSourceLabel,
  formatVersionRange,
  prowlerRegisterErrorMessage,
  type ProwlerImportSettings,
  type ProwlerScanImportSummary,
} from "./prowlerRegisterTransport";
import { ProwlerSettingsDrawer } from "./ProwlerSettingsDrawer";
import { useProwlerImportSettings } from "./useProwlerImportSettings";
import { useProwlerScans } from "./useProwlerScans";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { guide, SetupGuideLinks } from "../ui/GuideLinks";

/** The guide section on importing full Prowler scans. */
const PROWLER_GUIDE = guide("connector-setup", "import-full-prowler-aws-scans");

type RegisterTab = "scans" | "settings";

type RegisterRouteState = {
  after: string | null;
  page: number;
  tab: RegisterTab;
};

function parseRegisterRoute(search: string): RegisterRouteState {
  const params = new URLSearchParams(search);
  const rawAfter = params.get("after")?.trim() ?? "";
  const after = rawAfter.length > 0 ? rawAfter : null;
  const parsedPage = Number.parseInt(params.get("page") ?? "", 10);
  const page = after !== null && Number.isSafeInteger(parsedPage) && parsedPage >= 2 ? parsedPage : 1;
  const tab: RegisterTab = params.get("tab") === "settings" ? "settings" : "scans";
  return { after, page, tab };
}

function registerTabHref(tab: RegisterTab): string {
  return workspaceHref("prowler-scans", tab === "settings" ? { tab: "settings" } : undefined);
}

function registerTabSearch(tab: RegisterTab): string {
  const params = new URLSearchParams({ view: "prowler-scans" });
  if (tab === "settings") params.set("tab", "settings");
  return `?${params.toString()}`;
}

function buildRegisterHref(after: string | null, page: number): string {
  const params = new URLSearchParams();
  if (after && page > 1) {
    params.set("after", after);
    params.set("page", String(page));
  }
  return workspaceHref("prowler-scans", params);
}

function buildRegisterSearch(after: string | null, page: number): string {
  const params = new URLSearchParams({ view: "prowler-scans" });
  if (after && page > 1) {
    params.set("after", after);
    params.set("page", String(page));
  }
  return `?${params.toString()}`;
}

function accountSourceSummary(settings: ProwlerImportSettings): string {
  const source = accountSourceLabel(settings.accountSource);
  return settings.accountLocked ? translate("prowler.register.locked", { source }) : source;
}

/**
 * Prowler's page (`/connectors/prowler-scans`), opened from its row on Connectors, where it is listed as a file-import
 * connector: DESIGN.md pattern 1, as two link tabs: Imported scans, a newest-first cursor-paged list of one-column rows
 * with the import `FormDrawer`, and Import settings, frameless `Facts` edited in a `FormDrawer`.
 */
export function ProwlerScansPage({
  access,
  search,
  onNavigateSearch,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("security-operations");
  const canManage = reachesSection(access, "manageProwlerImports");
  const canOpenAws = access.workspaceId !== "demo" && !isRoleRestricted(access, "aws");
  const route = useMemo(() => parseRegisterRoute(search), [search]);
  const [importOpen, setImportOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  // Remember visited page cursors so Previous moves cleanly from page 3 -> 2 -> 1.
  const pageCursorsRef = useRef<Map<number, string | null>>(new Map([[1, null]]));
  pageCursorsRef.current.set(route.page, route.after);

  const scans = useProwlerScans(access, route.after);
  const settingsHook = useProwlerImportSettings(access, canManage && settingsOpen);

  const pageData = scans.data;
  const rows = pageData?.imports ?? [];
  const nextAfter = scans.current?.nextAfter ?? null;
  const settingsReply = settingsHook.data;
  const settings = settingsReply?.settings;

  const fromSearch = useMemo(() => {
    if (!route.after || route.page <= 1) return "";
    const params = new URLSearchParams({ after: route.after, page: String(route.page) });
    return `?${params.toString()}`;
  }, [route.after, route.page]);

  function getPageHref(targetPage: number): string {
    if (targetPage <= 1) return buildRegisterHref(null, 1);
    if (targetPage > route.page && nextAfter) return buildRegisterHref(nextAfter, targetPage);
    const known = pageCursorsRef.current.get(targetPage) ?? null;
    if (known) return buildRegisterHref(known, targetPage);
    return buildRegisterHref(null, 1);
  }

  function scanHref(scanId: string): string {
    return prowlerScanRecordHref(scanId, fromSearch ? { from: fromSearch } : undefined);
  }

  // One column of two-line rows (list-row spec): the report with its state at the end of the title line, over its
  // failures (first, so a phone's cut line keeps them), account and Prowler version, with the time it was observed in
  // the end slot of that line.
  const columns: TableColumn<ProwlerScanImportSummary>[] = [
    {
      key: "report",
      header: t("prowler.register.report"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (scan) => {
        const findings = t("prowler.register.findings", {
          count: scan.findingCount,
          value: formatInlineCount(scan.findingCount),
          failed: formatInlineCount(scan.failedCount),
        });
        const account = <Trans ns="security-operations" i18nKey="prowler.register.account" components={{
          account: <MachineText as="span" type="supporting" color="secondary">{scan.accountId}</MachineText>,
        }} />;
        const version = t("prowler.version", { version: scan.scannerVersion });
        return (
          <RowSummary
            title={(
              <Link href={scanHref(scan.id)} color="inherit">
                <BreakAtSeparators value={scan.fileName} />
              </Link>
            )}
            status={<LifecycleText kind="record" state={scan.isLatestByObservationTime ? "active" : "superseded"} />}
            columns={[
              { key: "findings", size: "text", content: findings },
              { key: "account", size: "reference", content: account },
              { key: "version", size: "short", content: version },
              { key: "observed", size: "time", content: <DateText value={scan.observedAt} withTime /> },
            ]}
            meta={(
              <InlineFacts>
                <InlineFact>{findings}</InlineFact>
                <InlineFact>{account}</InlineFact>
                <InlineFact>{version}</InlineFact>
              </InlineFacts>
            )}
            date={<DateText value={scan.observedAt} withTime />}
          />
        );
      },
    },
  ];

  const overlays = canManage ? (
    <>
      <ProwlerImportDrawer
        isOpen={importOpen}
        isSubmitting={scans.upload.isPending}
        settingsReply={settingsReply}
        onClose={() => setImportOpen(false)}
        onOpenSettings={() => {
          setImportOpen(false);
          setSettingsOpen(true);
        }}
        onUpload={(file) => scans.upload.mutateAsync(file)}
        onImported={() => {
          setImportOpen(false);
          if (route.page > 1) {
            pageCursorsRef.current = new Map([[1, null]]);
            onNavigateSearch(buildRegisterSearch(null, 1), { replace: true });
          }
        }}
      />

      <ProwlerSettingsDrawer
        isOpen={settingsOpen}
        isSubmitting={settingsHook.save.isPending}
        settingsReply={settingsReply}
        settingsLoading={settingsHook.status === "loading"}
        settingsError={settingsHook.failure}
        catalog={settingsHook.catalog}
        catalogLoading={settingsHook.catalogLoading}
        catalogError={settingsHook.catalogError}
        onRetrySettings={settingsHook.retry}
        onRetryCatalog={settingsHook.retryCatalog}
        onClose={() => setSettingsOpen(false)}
        onSave={(input) => settingsHook.save.mutateAsync(input)}
        onSaved={() => setSettingsOpen(false)}
      />
    </>
  ) : undefined;

  // The drawers stay when the page withdraws: a drawer that holds a refused save keeps what was entered.
  if (scans.status === "unauthorized" || settingsHook.status === "unauthorized") {
    return (
      <Page type="register" overlays={importOpen || settingsOpen ? overlays : undefined}>
        <PageUnavailable />
      </Page>
    );
  }

  if (scans.status === "not_found" && settingsHook.status === "not_found") {
    return (
      <Page type="register">
        <PageFailure
          kind="refresh"
          headingLevel={2}
          announcement="alert"
          title={t("prowler.register.notFound")}
          description={t("prowler.register.missing")}
          onRetry={() => { scans.retry(); settingsHook.retry(); }}
        />
      </Page>
    );
  }

  const scansLoadFailed = !pageData && (scans.status === "error" || scans.status === "not_found");
  const scansRefreshFailed = Boolean(pageData) && scans.status === "error";
  const scansFailed = scansLoadFailed || scansRefreshFailed;

  const settingsLoadFailed = !settings && (settingsHook.status === "error" || settingsHook.status === "not_found");
  const settingsRefreshFailed = Boolean(settings) && settingsHook.status === "error";
  const settingsFailed = settingsLoadFailed || settingsRefreshFailed;

  const retryFailed = () => {
    if (scansFailed) scans.retry();
    if (settingsFailed) settingsHook.retry();
  };

  let notice: ReactNode = undefined;
  if (scansLoadFailed || settingsLoadFailed) {
    const hasError =
      (scansLoadFailed && scans.status === "error")
      || (settingsLoadFailed && settingsHook.status === "error");
    const titleText = hasError
      ? scansLoadFailed && settingsLoadFailed
        ? t("prowler.register.loadAllFailed")
        : scansLoadFailed ? t("prowler.register.loadScansFailed") : t("prowler.editSettings.loadFailed")
      : scansLoadFailed ? t("prowler.register.notFound") : t("prowler.register.settingsNotFound");
    const descriptionText = scansRefreshFailed || settingsRefreshFailed
      ? scansRefreshFailed ? t("prowler.register.staleScans") : t("prowler.register.staleSettings")
      : scansLoadFailed && settingsLoadFailed
        ? t("prowler.register.retryAll")
        : scansLoadFailed
          ? scans.status === "not_found"
            ? t("prowler.register.historyNotFound")
            : prowlerRegisterErrorMessage(scans.failure, t("prowler.register.retryScans"))
          : settingsHook.status === "not_found"
            ? t("prowler.register.missingSettings")
            : prowlerRegisterErrorMessage(settingsHook.failure, t("prowler.register.retrySettings"));
    notice = (
      <PageFailure
        kind={hasError ? "load" : "refresh"}
        headingLevel={2}
        announcement="alert"
        title={titleText}
        description={descriptionText}
        onRetry={retryFailed}
      />
    );
  } else if (scansRefreshFailed || settingsRefreshFailed) {
    const description = scansRefreshFailed && settingsRefreshFailed
      ? t("prowler.register.lastLoaded")
      : scansRefreshFailed
        ? scans.loadedAt ? (
          <Trans ns="security-operations" i18nKey="prowler.register.lastScansAt" components={{
            date: <DateText value={new Date(scans.loadedAt).toISOString()} withTime />,
          }} />
        ) : t("prowler.register.lastScans")
        : settingsHook.loadedAt ? (
          <Trans ns="security-operations" i18nKey="prowler.register.lastSettingsAt" components={{
            date: <DateText value={new Date(settingsHook.loadedAt).toISOString()} withTime />,
          }} />
        ) : t("prowler.register.lastSettings");
    notice = (
      <PageFailure
        kind="refresh"
        headingLevel={2}
        announcement="alert"
        title={scansRefreshFailed && settingsRefreshFailed
          ? t("prowler.register.refreshAllFailed")
          : scansRefreshFailed ? t("prowler.register.refreshScansFailed") : t("prowler.register.refreshSettingsFailed")}
        description={description}
        onRetry={retryFailed}
      />
    );
  }

  const countText = pageData
    ? route.page > 1
      ? t("prowler.register.pageCount", {
        page: formatInlineCount(route.page),
        count: rows.length,
        value: formatInlineCount(rows.length),
      })
      : t("prowler.register.scanCount", { count: rows.length, value: formatInlineCount(rows.length) })
    : undefined;

  const scansMeta = pageData ? (
    <InlineFacts
      items={[
        countText,
        scansRefreshFailed && scans.loadedAt
          ? <Trans ns="security-operations" i18nKey="prowler.register.loaded" components={{ date: <DateText value={new Date(scans.loadedAt).toISOString()} withTime /> }} />
          : undefined,
      ]}
    />
  ) : undefined;

  const supportedProwlerText = settingsReply
    ? t("prowler.version", { version: formatVersionRange(settingsReply.supportedVersionRange, settingsReply.supportedReleases) })
    : undefined;

  const settingsMeta = settings ? (
    <InlineFacts
      items={[
        supportedProwlerText,
        settings.updatedAt ? <Trans ns="security-operations" i18nKey="prowler.register.updated" components={{ date: <DateText value={settings.updatedAt} withTime /> }} /> : undefined,
        settingsRefreshFailed && settingsHook.loadedAt
          ? <Trans ns="security-operations" i18nKey="prowler.register.loaded" components={{ date: <DateText value={new Date(settingsHook.loadedAt).toISOString()} withTime /> }} />
          : undefined,
      ]}
    />
  ) : undefined;

  const accountMissing = Boolean(settings && !settings.expectedAccountId);
  // Without an account the drawer itself says so and opens the settings, so the button stays usable; it waits only for
  // the settings to load.
  const storageNotSetUp = canManage && settingsReply?.documentStorageAvailable === false;
  const importDisabledReason = !settings
    ? settingsLoadFailed
      ? t("prowler.register.loadBeforeImport")
      : t("prowler.register.loading")
    : storageNotSetUp
      ? t("prowler.register.storageNeeded")
      : undefined;

  const showSetupEmptyState = Boolean(
    pageData && rows.length === 0 && settings && accountMissing && !scansLoadFailed && !settingsLoadFailed,
  );

  const settingsFacts: FactItem[] = settings ? [
    {
      label: t("prowler.awsAccount"),
      value: settings.expectedAccountId ? (
        <TightStack>
          <MachineText>{settings.expectedAccountId}</MachineText>
          <Text type="supporting" color="secondary">{accountSourceSummary(settings)}</Text>
        </TightStack>
      ) : (
        <Text color="secondary">{t("prowler.notSet")}</Text>
      ),
    },
    {
      label: t("prowler.expectedChecks"),
      value: settings.expectedChecks.length > 0 ? (
        <TightStack>
          <Text hasTabularNumbers>
            {t("prowler.register.checkCount", {
              count: settings.expectedChecks.length,
              value: formatInlineCount(settings.expectedChecks.length),
            })}
          </Text>
          <Text type="supporting" color="secondary">
            {settings.expectedChecks.map(formatProwlerCheckTitle).join(", ")}
          </Text>
        </TightStack>
      ) : (
        <Text color="secondary">{t("prowler.register.anyInScan")}</Text>
      ),
    },
    {
      label: t("prowler.expectedRegions"),
      value: settings.expectedRegions.length > 0 ? (
        <MachineText><BreakAtSeparators value={settings.expectedRegions.join(", ")} /></MachineText>
      ) : (
        <Text color="secondary">{t("prowler.register.anyInScan")}</Text>
      ),
    },
    {
      label: t("prowler.expectedServices"),
      value: settings.expectedServices.length > 0 ? (
        <Text>{settings.expectedServices.map(formatAwsServiceName).join(", ")}</Text>
      ) : (
        <Text color="secondary">{t("prowler.register.anyInScan")}</Text>
      ),
    },
  ] : [];

  // The page's two views are its own tabs, each at its address: the imported scans and the import settings. The scan
  // count, or the settings' facts and the edit action, sit at the right end of the same row instead of in two region
  // headings. The set-up state, before an account is set, has no tabs.
  const tabsRow = showSetupEmptyState ? null : (
    <ViewTabs
      label={t("prowler.scans")}
      tabs={[
        { id: "scans", label: t("prowler.register.imported"), href: registerTabHref("scans") },
        { id: "settings", label: t("prowler.importSettings"), href: registerTabHref("settings") },
      ]}
      currentId={route.tab}
      onSelect={(id) => onNavigateSearch(registerTabSearch(id === "settings" ? "settings" : "scans"))}
      end={(
        <InlineRow>
          {route.tab === "settings" ? settingsMeta : scansMeta}
          {route.tab === "settings" && canManage && (
            <Button label={t("prowler.register.edit")} variant="secondary" onClick={() => setSettingsOpen(true)} />
          )}
        </InlineRow>
      )}
    />
  );

  return (
    <PageHostProvider areaTabs={tabsRow}>
      <Page
        type="register"
        notice={notice}
        primaryAction={canManage && !showSetupEmptyState ? (
          <Button
            label={t("prowler.importScan")}
            variant="primary"
            isDisabled={Boolean(importDisabledReason)}
            tooltip={importDisabledReason}
            onClick={() => setImportOpen(true)}
          />
        ) : undefined}
        overlays={overlays}
      >
        {storageNotSetUp && (
          <ServerCapabilityNotSetUp
            capability="document-storage"
            consequence={t("prowler.register.storageNeeded")}
            access={access}
            headingLevel={2}
          />
        )}
        {showSetupEmptyState ? (
          canManage ? (
            <>
              <Region
                title={t("prowler.register.setup")}
                meta={supportedProwlerText}
              >
                <ContentStack>
                  <EmptyState
                    isCompact
                    headingLevel={3}
                    title={t("prowler.register.setAccountTitle")}
                    description={t("prowler.register.setAccountHint")}
                    actions={(
                      <Actions stretchBelow="narrow">
                        <Button
                          label={t("prowler.register.setAccount")}
                          variant="secondary"
                          onClick={() => setSettingsOpen(true)}
                        />
                        {canOpenAws && (
                          <ActionLink href={workspaceHref("aws")} label={t("prowler.register.openConnector")} />
                        )}
                        <SetupGuideLinks isFlush guide={PROWLER_GUIDE} />
                      </Actions>
                    )}
                  />
                </ContentStack>
              </Region>

              <Region title={t("prowler.howToExport")}>
                <ProwlerExportInstructions settings={settings} />
              </Region>
            </>
          ) : (
            <Region
              title={t("prowler.register.imported")}
              meta={scansMeta}
            >
              <EmptyState
                isCompact
                headingLevel={3}
                title={t("prowler.register.notConfigured")}
                description={t("prowler.register.askAdmin")}
              />
            </Region>
          )
        ) : (
          route.tab === "settings" ? (
            <ContentStack as="section" aria-label={t("prowler.importSettings")} aria-busy={settingsHook.isFetching || undefined}>
              {!settings ? (
                settingsLoadFailed ? (
                  <Text color="secondary">{t("prowler.unavailable")}</Text>
                ) : (
                  <RegionSkeleton label={t("prowler.register.loadingSettings")} rows={4} />
                )
              ) : (
                <Facts placement="page" aria-label={t("prowler.register.settings")} items={settingsFacts} />
              )}
            </ContentStack>
          ) : (
            <ContentStack aria-busy={scans.isFetching || undefined}>
              {!pageData ? (
                scansLoadFailed ? (
                  <Text color="secondary">{t("prowler.unavailable")}</Text>
                ) : (
                  <RegionSkeleton label={t("prowler.register.loadingScans")} rows={4} />
                )
              ) : rows.length > 0 ? (
                <RegisterTable
                  kind="records"
                  aria-label={t("prowler.scans")}
                  data={rows}
                  idKey="id"
                  columns={columns}
                  isOneColumnList
                  pagination={(route.page > 1 || nextAfter !== null) ? (
                    <Pager
                      label={t("prowler.register.pages")}
                      page={route.page}
                      pageSize={REGISTER_PAGE_SIZE}
                      itemCount={rows.length}
                      hasMore={nextAfter !== null}
                      getPageHref={getPageHref}
                      isDisabled={!scans.settled}
                    />
                  ) : undefined}
                />
              ) : (
                <>
                  <EmptyState
                    isCompact
                    headingLevel={3}
                    title={t("prowler.register.empty")}
                    description={
                      canManage
                        ? t("prowler.register.uploadHint")
                        : t("prowler.register.emptyHint")
                    }
                  />
                  {canManage && (
                    <Collapsible
                      defaultIsOpen={false}
                      trigger={<Text as="span" type="label">{t("prowler.howToExport")}</Text>}
                    >
                      <ProwlerExportInstructions settings={settings} />
                    </Collapsible>
                  )}
                </>
              )}
            </ContentStack>
          )
        )}
      </Page>
    </PageHostProvider>
  );
}
