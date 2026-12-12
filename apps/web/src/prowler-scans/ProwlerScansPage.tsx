import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useId, useMemo, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { prowlerScanRecordHref, workspaceHref } from "../routes/paths";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import {
  Actions,
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  TightStack,
  type FactItem,
} from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { formatAwsServiceName, formatProwlerCheckTitle } from "./checkLabels";
import { ProwlerExportInstructions } from "./ProwlerExportInstructions";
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

function accountSourceSummary(settings: ProwlerImportSettings): string {
  const source = accountSourceLabel(settings.accountSource);
  return settings.accountLocked ? `${source} · Locked after scan import` : source;
}

function scopeCountLabel(count: number, singular: string, plural: string): string {
  if (count === 0) return "Any in scan";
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
  const canOpenAws = access.workspaceId !== "demo" && !isRoleRestricted(access, "aws");
  const importDisabledReasonId = useId();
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
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Prowler scans unavailable"
          description="Could not confirm workspace access for Prowler scans."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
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
          title="Prowler scans not found"
          description="The Prowler scan register could not be found for this workspace."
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
      <PageFailure
        kind={hasError ? "load" : "refresh"}
        headingLevel={2}
        announcement="alert"
        title={titleText}
        description={descriptionText}
        onRetry={retryFailed}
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
      <PageFailure
        kind="refresh"
        headingLevel={2}
        announcement="alert"
        title={`Could not refresh ${joinParts(refreshFailedParts)}`}
        description={description}
        onRetry={retryFailed}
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

  const supportedProwlerText = settingsReply
    ? `Prowler ${formatVersionRange(settingsReply.supportedVersionRange, settingsReply.supportedReleases)}`
    : undefined;

  const settingsMeta = settings
    ? settingsRefreshFailed && settingsHook.loadedAt ? (
      settings.updatedAt ? (
        <>
          {supportedProwlerText ? `${supportedProwlerText} · ` : null}
          Updated <DateText value={settings.updatedAt} withTime /> · Loaded{" "}
          <DateText value={new Date(settingsHook.loadedAt).toISOString()} withTime />
        </>
      ) : (
        <>
          {supportedProwlerText ? `${supportedProwlerText} · ` : null}
          Loaded <DateText value={new Date(settingsHook.loadedAt).toISOString()} withTime />
        </>
      )
    ) : settings.updatedAt ? (
      <>
        {supportedProwlerText ? `${supportedProwlerText} · ` : null}
        Updated <DateText value={settings.updatedAt} withTime />
      </>
    ) : supportedProwlerText
    : undefined;

  const accountMissing = Boolean(settings && !settings.expectedAccountId);
  const importDisabledReason = !settings
    ? settingsLoadFailed
      ? "Load import settings before importing a scan."
      : "Loading import settings."
    : accountMissing
      ? "Set a 12-digit AWS account ID before importing a scan."
      : undefined;

  const showSetupEmptyState = Boolean(
    pageData && rows.length === 0 && settings && accountMissing && !scansLoadFailed && !settingsLoadFailed,
  );

  const settingsFacts: FactItem[] = settings ? [
    {
      label: "AWS account",
      value: settings.expectedAccountId ? (
        <TightStack>
          <MachineText>{settings.expectedAccountId}</MachineText>
          <Text type="supporting" color="secondary">{accountSourceSummary(settings)}</Text>
        </TightStack>
      ) : (
        <Text color="secondary">Not set</Text>
      ),
    },
    {
      label: "Expected checks",
      value: settings.expectedChecks.length > 0 ? (
        <TightStack>
          <Text hasTabularNumbers>{scopeCountLabel(settings.expectedChecks.length, "check", "checks")}</Text>
          <Text type="supporting" color="secondary">
            {settings.expectedChecks.map(formatProwlerCheckTitle).join(", ")}
          </Text>
        </TightStack>
      ) : (
        <Text color="secondary">Any in scan</Text>
      ),
    },
    {
      label: "Expected regions",
      value: settings.expectedRegions.length > 0 ? (
        <MachineText><BreakAtSeparators value={settings.expectedRegions.join(", ")} /></MachineText>
      ) : (
        <Text color="secondary">Any in scan</Text>
      ),
    },
    {
      label: "Expected services",
      value: settings.expectedServices.length > 0 ? (
        <Text>{settings.expectedServices.map(formatAwsServiceName).join(", ")}</Text>
      ) : (
        <Text color="secondary">Any in scan</Text>
      ),
    },
  ] : [];

  return (
    <Page
      type="register"
      description="Import AWS reports from Prowler, an open-source AWS security scanner, and track scope coverage."
      notice={notice}
      primaryAction={canManage ? (
        <Button
          label="Import scan"
          variant="primary"
          isDisabled={Boolean(importDisabledReason)}
          tooltip={importDisabledReason}
          aria-describedby={showSetupEmptyState ? importDisabledReasonId : undefined}
          onClick={() => setImportOpen(true)}
        />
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
      {showSetupEmptyState ? (
        canManage ? (
          <>
            <Region
              title="Set up Prowler imports"
              meta={supportedProwlerText}
            >
              <ContentStack id={importDisabledReasonId}>
                <EmptyState
                  isCompact
                  headingLevel={3}
                  title="Set an AWS account to import scans"
                  description="Save your 12-digit AWS account ID or connect AWS to import JSON-OCSF reports."
                  actions={(
                    <Actions stretchBelow="narrow">
                      <Button
                        label="Set AWS account"
                        variant="secondary"
                        onClick={() => setSettingsOpen(true)}
                      />
                      {canOpenAws && (
                        <Button
                          label="Open AWS connector"
                          variant="ghost"
                          href={workspaceHref("aws")}
                        />
                      )}
                    </Actions>
                  )}
                />
              </ContentStack>
            </Region>

            <Region title="How to export a report from Prowler">
              <ProwlerExportInstructions settings={settings} />
            </Region>
          </>
        ) : (
          <Region
            title="Imported scans"
            meta={scansMeta}
          >
            <EmptyState
              isCompact
              headingLevel={3}
              title="Prowler imports are not set up yet"
              description="Ask a workspace administrator or compliance manager to set an AWS account and import Prowler reports."
            />
          </Region>
        )
      ) : (
        <>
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
                <>
                  <EmptyState
                    isCompact
                    headingLevel={3}
                    title="No Prowler scans imported"
                    description={
                      canManage
                        ? "Use Import scan above to upload a Prowler AWS JSON-OCSF report and record scope coverage."
                        : "Imported Prowler AWS scans for this workspace appear here."
                    }
                  />
                  {canManage && (
                    <Collapsible
                      defaultIsOpen={false}
                      trigger={<Text as="span" type="label">How to export a report from Prowler</Text>}
                    >
                      <ProwlerExportInstructions settings={settings} />
                    </Collapsible>
                  )}
                </>
              )}
            </ContentStack>
          </Region>

          <Region
            title="Import settings"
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
              <Facts placement="page" aria-label="Prowler import settings" items={settingsFacts} />
            )}
          </Region>
        </>
      )}
    </Page>
  );
}

export default ProwlerScansPage;
