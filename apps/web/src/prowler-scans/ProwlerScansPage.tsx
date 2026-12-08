import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMemo, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { prowlerScanRecordHref, workspaceHref } from "../routes/paths";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  DividerRow,
  DividerRows,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  Page,
  Region,
  RegisterTable,
} from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { reachesSection } from "../workspace-session/capabilities";
import { ProwlerImportDrawer } from "./ProwlerImportDrawer";
import {
  accountSourceLabel,
  formatByteSize,
  formatVersionRange,
  prowlerRegisterErrorMessage,
  type ProwlerImportSettings,
  type ProwlerScanImportSummary,
} from "./prowlerRegisterTransport";
import { ProwlerSettingsDrawer } from "./ProwlerSettingsDrawer";
import { useProwlerImportSettings } from "./useProwlerImportSettings";
import { useProwlerScans } from "./useProwlerScans";

type RegisterRouteState = {
  after: string | null;
  page: number;
};

function parseRegisterRoute(search: string): RegisterRouteState {
  const params = new URLSearchParams(search);
  const rawAfter = params.get("after")?.trim() ?? "";
  const after = rawAfter.length > 0 ? rawAfter : null;
  const parsedPage = Number.parseInt(params.get("page") ?? "", 10);
  const page = after !== null && Number.isSafeInteger(parsedPage) && parsedPage >= 2 ? parsedPage : 1;
  return { after, page };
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

function formatScopeSummary(settings: ProwlerImportSettings): string {
  const parts: string[] = [];
  if (settings.expectedChecks.length > 0) {
    parts.push(`${settings.expectedChecks.length} ${settings.expectedChecks.length === 1 ? "check" : "checks"}`);
  }
  if (settings.expectedRegions.length > 0) {
    parts.push(`${settings.expectedRegions.length} ${settings.expectedRegions.length === 1 ? "region" : "regions"}`);
  }
  if (settings.expectedServices.length > 0) {
    parts.push(`${settings.expectedServices.length} ${settings.expectedServices.length === 1 ? "service" : "services"}`);
  }
  return parts.length > 0 ? parts.join(" · ") : "None configured";
}

function accountPolicyExplanation(settings: ProwlerImportSettings): string {
  if (settings.accountLocked) {
    return settings.accountSource === "aws_connector"
      ? "Managed by the workspace's AWS connector and locked to existing scan history."
      : "Locked to the AWS account of existing scan history.";
  }
  if (settings.configuredAwsConnectorAccountId) {
    return "Provided automatically by the workspace's configured AWS connector.";
  }
  if (settings.declaredAccountId) {
    return "Declared in workspace Prowler settings. Locks automatically after the first scan import.";
  }
  return "Configure a 12-digit AWS account ID or connect the AWS connector before importing scans.";
}

function scopeCountLabel(count: number, singular: string, plural: string): string {
  if (count === 0) return "None configured";
  return `${count} ${count === 1 ? singular : plural}`;
}

function joinParts(parts: readonly string[]): string {
  if (parts.length <= 1) return parts[0] ?? "";
  return `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

/**
 * Prowler scans register (`/prowler-scans`): DESIGN.md pattern 1 (Astryx `table-filter` register
 * with frameless `Facts`, newest-first cursor-paged scan list, import `FormDrawer`, and settings
 * shown on the register and edited in a `FormDrawer`).
 */
export function ProwlerScansPage({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const canManage = reachesSection(access, "manageProwlerImports");
  const route = useMemo(() => parseRegisterRoute(search), [search]);
  const [importOpen, setImportOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  // Remember visited page cursors so Previous moves cleanly from page 3 -> 2 -> 1.
  const pageCursorsRef = useRef<Map<number, string | null>>(new Map([[1, null]]));
  pageCursorsRef.current.set(route.page, route.after);

  const scans = useProwlerScans(access, route.after, onAccessChange);
  const settingsHook = useProwlerImportSettings(access, canManage && settingsOpen, onAccessChange);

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

  const desktopColumns: TableColumn<ProwlerScanImportSummary>[] = [
    {
      key: "report",
      header: "Report",
      width: proportional(2),
      renderCell: (scan) => (
        <ItemLines
          lead={(
            <Link href={scanHref(scan.id)} hasUnderline>
              <BreakAtSeparators value={scan.fileName} />
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>
                AWS <MachineText as="span" type="supporting" color="secondary">{scan.accountId}</MachineText>
              </InlineFact>
              <InlineFact>Prowler {scan.scannerVersion}</InlineFact>
              <InlineFact>{formatByteSize(scan.sourceSizeBytes)}</InlineFact>
            </InlineFacts>
          )}
        />
      ),
    },
    {
      key: "observed",
      header: "Observed",
      width: pixel(190),
      renderCell: (scan) => <DateText value={scan.observedAt} withTime />,
    },
    {
      key: "findings",
      header: "Findings",
      width: proportional(1),
      renderCell: (scan) => (
        <ItemLines
          lead={<Text hasTabularNumbers>{scan.findingCount} {scan.findingCount === 1 ? "finding" : "findings"}</Text>}
          supporting={(
            <InlineFacts>
              <InlineFact>{scan.passedCount} passed</InlineFact>
              <InlineFact>{scan.failedCount} failed</InlineFact>
              {scan.mutedCount > 0 && <InlineFact>{scan.mutedCount} muted</InlineFact>}
              {scan.insufficientEvidenceCount > 0 && (
                <InlineFact>{scan.insufficientEvidenceCount} insufficient</InlineFact>
              )}
            </InlineFacts>
          )}
        />
      ),
    },
    {
      key: "status",
      header: "Status",
      width: pixel(140),
      renderCell: (scan) => (
        <LifecycleText kind="record" state={scan.isLatestByObservationTime ? "active" : "superseded"} />
      ),
    },
  ];

  const narrowColumns: TableColumn<ProwlerScanImportSummary>[] = [
    {
      key: "scan",
      header: "Scan",
      width: proportional(1),
      renderCell: (scan) => (
        <ItemLines
          lead={(
            <Link href={scanHref(scan.id)} hasUnderline>
              <BreakAtSeparators value={scan.fileName} />
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact><DateText value={scan.observedAt} withTime /></InlineFact>
              <InlineFact>Prowler {scan.scannerVersion}</InlineFact>
              <InlineFact>
                AWS <MachineText as="span" type="supporting" color="secondary">{scan.accountId}</MachineText>
              </InlineFact>
            </InlineFacts>
          )}
          body={(
            <InlineRow>
              <LifecycleText kind="record" state={scan.isLatestByObservationTime ? "active" : "superseded"} />
              <Text hasTabularNumbers color="secondary">
                {scan.findingCount} findings · {scan.failedCount} failed
              </Text>
            </InlineRow>
          )}
        />
      ),
    },
  ];

  if (scans.status === "unauthorized" || settingsHook.status === "unauthorized") {
    return (
      <Page type="register">
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Prowler scans unavailable</Heading>}
          description="Could not confirm workspace access for Prowler scans."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  if (scans.status === "not_found" && settingsHook.status === "not_found") {
    return (
      <Page type="register">
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Prowler scans not found</Heading>}
          description="The Prowler scan register could not be found for this workspace."
          endContent={<Button label="Retry" variant="secondary" onClick={() => { scans.retry(); settingsHook.retry(); }} />}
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

  const loadFailedParts: string[] = [];
  if (scansLoadFailed) loadFailedParts.push("Prowler scans");
  if (settingsLoadFailed) loadFailedParts.push("import settings");

  const refreshFailedParts: string[] = [];
  if (scansRefreshFailed) refreshFailedParts.push("Prowler scans");
  if (settingsRefreshFailed) refreshFailedParts.push("import settings");

  const retryFailed = () => {
    if (scansFailed) scans.retry();
    if (settingsFailed) settingsHook.retry();
  };

  let notice: ReactNode = undefined;
  if (loadFailedParts.length > 0) {
    const hasError =
      (scansLoadFailed && scans.status === "error")
      || (settingsLoadFailed && settingsHook.status === "error");
    const titleText = hasError
      ? `Could not load ${joinParts(loadFailedParts)}`
      : `${loadFailedParts[0] === "Prowler scans" ? "Prowler scans" : "Import settings"} not found`;
    const descriptionText = refreshFailedParts.length > 0
      ? `Showing the last loaded ${joinParts(refreshFailedParts)}. Try loading the missing data again.`
      : loadFailedParts.length > 1
        ? "Try loading imported scans and workspace import settings again."
        : scansLoadFailed
          ? scans.status === "not_found"
            ? "The Prowler scan history could not be found for this workspace."
            : prowlerRegisterErrorMessage(scans.failure, "Try loading imported scans again.")
          : settingsHook.status === "not_found"
            ? "Workspace Prowler import settings could not be found."
            : prowlerRegisterErrorMessage(settingsHook.failure, "Try loading workspace Prowler import settings again.");
    notice = (
      <Banner
        status={hasError ? "error" : "warning"}
        role="alert"
        title={<Heading level={2}>{titleText}</Heading>}
        description={descriptionText}
        endContent={<Button label="Retry" variant="secondary" onClick={retryFailed} />}
      />
    );
  } else if (refreshFailedParts.length > 0) {
    const description = refreshFailedParts.length > 1
      ? "Showing the last loaded scans and import settings, loaded at the times beside each heading."
      : scansRefreshFailed
        ? scans.loadedAt ? (
          <>
            Showing the last loaded scans from{" "}
            <DateText value={new Date(scans.loadedAt).toISOString()} withTime />.
          </>
        ) : "Showing the last loaded scans."
        : settingsHook.loadedAt ? (
          <>
            Showing the last loaded import settings from{" "}
            <DateText value={new Date(settingsHook.loadedAt).toISOString()} withTime />.
          </>
        ) : "Showing the last loaded import settings.";
    notice = (
      <Banner
        status="warning"
        role="alert"
        title={<Heading level={2}>Could not refresh {joinParts(refreshFailedParts)}</Heading>}
        description={description}
        endContent={<Button label="Retry" variant="secondary" onClick={retryFailed} />}
      />
    );
  }

  const countText = pageData
    ? route.page > 1
      ? `Page ${route.page} · ${rows.length} ${rows.length === 1 ? "scan" : "scans"} shown`
      : `${rows.length} ${rows.length === 1 ? "scan" : "scans"} shown`
    : undefined;

  const scansMeta = pageData
    ? scansRefreshFailed && scans.loadedAt ? (
      <>
        {countText} · Loaded <DateText value={new Date(scans.loadedAt).toISOString()} withTime />
      </>
    ) : countText
    : undefined;

  const settingsMeta = settings
    ? settingsRefreshFailed && settingsHook.loadedAt ? (
      settings.updatedAt ? (
        <>
          Updated <DateText value={settings.updatedAt} withTime /> · Loaded{" "}
          <DateText value={new Date(settingsHook.loadedAt).toISOString()} withTime />
        </>
      ) : (
        <>Loaded <DateText value={new Date(settingsHook.loadedAt).toISOString()} withTime /></>
      )
    ) : settings.updatedAt ? (
      <>Updated <DateText value={settings.updatedAt} withTime /></>
    ) : undefined
    : undefined;

  return (
    <Page
      type="register"
      notice={notice}
      primaryAction={canManage ? (
        <Button
          label="Import scan"
          variant="primary"
          onClick={() => setImportOpen(true)}
        />
      ) : undefined}
      facts={settings && settingsReply ? (
        <Facts placement="page" aria-label="Prowler import configuration">
          <MetadataListItem label="Expected AWS account">
            {settings.expectedAccountId
              ? <MachineText>{settings.expectedAccountId}</MachineText>
              : <Text color="secondary">Not configured</Text>}
          </MetadataListItem>
          <MetadataListItem label="Account source">
            {settings.accountSource === "unconfigured"
              ? <Text color="secondary">{accountSourceLabel(settings.accountSource)}</Text>
              : accountSourceLabel(settings.accountSource)}
          </MetadataListItem>
          <MetadataListItem label="Expected scope">
            {formatScopeSummary(settings)}
          </MetadataListItem>
          <MetadataListItem label="Supported Prowler">
            {formatVersionRange(settingsReply.supportedVersionRange, settingsReply.supportedReleases)}
          </MetadataListItem>
        </Facts>
      ) : undefined}
      overlays={canManage ? (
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
      ) : undefined}
    >
      <Region
        title="Imported scans"
        meta={scansMeta}
        aria-busy={scans.isFetching || undefined}
      >
        <ContentStack>
          {!pageData ? (
            scansLoadFailed ? (
              <Text color="secondary">Not available</Text>
            ) : (
              <RegionSkeleton label="Loading imported Prowler scans" rows={4} />
            )
          ) : rows.length > 0 ? (
            <RegisterTable
              kind="records"
              aria-label="Prowler scans"
              data={rows}
              idKey="id"
              columns={desktopColumns}
              narrowColumns={narrowColumns}
              verticalAlign="middle"
              pagination={(route.page > 1 || nextAfter !== null) ? (
                <Pagination
                  variant="none"
                  label="Prowler scan pages"
                  page={route.page}
                  hasMore={nextAfter !== null}
                  onChange={() => undefined}
                  getPageHref={getPageHref}
                  isDisabled={!scans.settled}
                />
              ) : undefined}
            />
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No Prowler scans imported"
              description={
                canManage
                  ? settings && !settings.expectedAccountId
                    ? "Configure an expected AWS account in Import settings, then upload a Prowler AWS JSON-OCSF report."
                    : "Import a Prowler AWS JSON-OCSF report to record findings, expected-scope coverage and framework suggestions."
                  : "Imported Prowler AWS scans for this workspace appear here."
              }
              actions={
                canManage
                  ? settings && !settings.expectedAccountId
                    ? <Button label="Edit settings" variant="secondary" onClick={() => setSettingsOpen(true)} />
                    : <Button label="Import scan" variant="secondary" onClick={() => setImportOpen(true)} />
                  : undefined
              }
            />
          )}
        </ContentStack>
      </Region>

      <Region
        title="Import settings"
        description="AWS account binding and expected scope evaluated on every imported scan."
        meta={settingsMeta}
        actions={canManage ? (
          <Button
            label="Edit settings"
            variant="secondary"
            onClick={() => setSettingsOpen(true)}
          />
        ) : undefined}
        aria-busy={settingsHook.isFetching || undefined}
      >
        {!settings ? (
          settingsLoadFailed ? (
            <Text color="secondary">Not available</Text>
          ) : (
            <RegionSkeleton label="Loading Prowler import settings" rows={4} />
          )
        ) : (
          <DividerRows kind="settings" aria-label="Prowler import settings">
            <DividerRow aria-label="AWS account">
              <ItemLines
                lead="AWS account"
                supporting={(
                  <InlineFacts>
                    <InlineFact>{accountSourceLabel(settings.accountSource)}</InlineFact>
                    {settings.accountLocked && <InlineFact>Locked after scan import</InlineFact>}
                  </InlineFacts>
                )}
                body={settings.expectedAccountId ? (
                  <InlineRow>
                    <MachineText>{settings.expectedAccountId}</MachineText>
                    <Text color="secondary">{accountPolicyExplanation(settings)}</Text>
                  </InlineRow>
                ) : (
                  <Text color="secondary">{accountPolicyExplanation(settings)}</Text>
                )}
              />
            </DividerRow>
            <DividerRow aria-label="Expected checks">
              <ItemLines
                lead="Expected checks"
                supporting={scopeCountLabel(settings.expectedChecks.length, "check", "checks")}
                body={settings.expectedChecks.length > 0
                  ? <MachineText><BreakAtSeparators value={settings.expectedChecks.join(", ")} /></MachineText>
                  : undefined}
              />
            </DividerRow>
            <DividerRow aria-label="Expected regions">
              <ItemLines
                lead="Expected regions"
                supporting={scopeCountLabel(settings.expectedRegions.length, "region", "regions")}
                body={settings.expectedRegions.length > 0
                  ? <MachineText><BreakAtSeparators value={settings.expectedRegions.join(", ")} /></MachineText>
                  : undefined}
              />
            </DividerRow>
            <DividerRow aria-label="Expected services">
              <ItemLines
                lead="Expected services"
                supporting={scopeCountLabel(settings.expectedServices.length, "service", "services")}
                body={settings.expectedServices.length > 0
                  ? <MachineText><BreakAtSeparators value={settings.expectedServices.join(", ")} /></MachineText>
                  : undefined}
              />
            </DividerRow>
          </DividerRows>
        )}
      </Region>
    </Page>
  );
}

export default ProwlerScansPage;
