import { PersonCell } from "../ui/layout/RowFacts";
import { Trans, useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import { Fragment } from "react";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
  CountLinks,
  EmptyState,
  Facts,
  FilterBar,
  FilterFooter,
  FilterSelector,
  InlineFacts,
  PageFailure,
  RecordPages,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person, personFact } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { deviceKey, type DeviceFilter, type DeviceSetting, type DeviceSource, type PostureDevice } from "./devicesTransport";
import { hasFirewallAndAntivirus, DeviceSettingsMark, platformLabels } from "./deviceSettings";
import { DEVICE_FILTERS } from "./listFilters";
import { devicesPageQuery, statementsPageQuery } from "./queries";
import { StatedComputers } from "./StatedComputers";
import { peopleHref, type PeopleRoute } from "./route";
import { TextLink } from "../ui/layout/TextLink";

const FIRST_PAGE = { page: 1, peek: null } as const;

type DeviceRow = PostureDevice & { deviceKey: string };

const STANDING_OPTIONS: { value: DeviceFilter; label: string }[] = [
  { value: "all", get label() { return translate("deviceList.everyDevice"); } },
  { value: "attention", get label() { return translate("deviceList.needsAttention"); } },
  { value: "meets", get label() { return translate("deviceList.meetsChecks"); } },
  { value: "partly_reported", get label() { return translate("deviceList.partlyReported"); } },
  { value: "not_reported", get label() { return translate("deviceList.nothingReported"); } },
  { value: "unassigned", get label() { return translate("deviceList.noPerson"); } },
];

/** The device managers that keep their devices as of the last full read when a sync is incomplete; the others list none. */
const KEEPS_LAST_FULL_READ: readonly PostureDevice["provider"][] = ["fleet", "kandji"];

/** `macOS 15.2`, or the platform alone when the device manager reports no version. */
export function osText(device: PostureDevice): string {
  return device.osVersion ? translate("deviceList.platformVersion", { platform: platformLabels[device.platform], version: device.osVersion }) : platformLabels[device.platform];
}

/** The device's name, else its serial number; a device the manager names neither way is an unnamed device. */
export function deviceName(device: PostureDevice): string {
  return device.name ?? device.serialNumber ?? translate("deviceList.unnamedDevice");
}

/** Who uses a device, as one fact on its meta line. */
function ownerFact(device: PostureDevice): string {
  return device.owner ? personFact(device.owner) : translate("deviceList.noPerson");
}

function seenFact(device: PostureDevice) {
  return device.lastSeenAt ? <Fragment key="seen">{translate("deviceList.seen")} <DateText value={device.lastSeenAt} /></Fragment> : undefined;
}

function incompleteSources(sources: DeviceSource[]): DeviceSource[] {
  return sources.filter((source) => !source.complete);
}

function labels(sources: DeviceSource[]): string {
  return sources.map((source) => source.label).join(", ");
}

/** What an incomplete sync means for each source's devices: kept as of the last full read, or not listed until one. */
function incompleteText(sources: DeviceSource[]): string {
  const kept = sources.filter((source) => KEEPS_LAST_FULL_READ.includes(source.provider));
  const dropped = sources.filter((source) => !KEEPS_LAST_FULL_READ.includes(source.provider));
  return [
    kept.length > 0 && translate("deviceList.lastFullRead", { sources: labels(kept) }),
    dropped.length > 0 && translate("deviceList.hiddenDevices", { sources: labels(dropped) }),
  ].filter(Boolean).join(" ");
}

/**
 * The Devices tab (DESIGN.md pattern 1, register, as one-column list rows): every managed device the connected device
 * managers list, by person, with the settings they report, the summary counts and filters in the URL, and a device's
 * peek over the list.
 */
export default function DeviceList({
  access,
  route,
  onNavigate,
}: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
}) {
  const { t } = useTranslation("people");
  const narrow = useIsNarrow();
  const query = useQuery(devicesPageQuery(access, { q: route.q, standing: route.standing, person: null, page: route.page }));
  const data = query.data;
  const devices = data?.devices ?? [];
  const showsStatements = !route.q.trim() && route.standing === "all" && route.page === 1;
  const statements = useQuery({ ...statementsPageQuery(access, { person: null, page: 1 }), enabled: showsStatements }).data;
  // What people state comes before an empty list of devices, and after a list that holds any.
  const statementsFirst = data?.summary.total === 0 && Boolean(statements?.asking || statements?.people.length);
  const stated = showsStatements && <StatedComputers key="stated" access={access} />;
  const searchBox = useDebouncedSearch(route.q, (committed) => onNavigate({ q: committed, ...FIRST_PAGE }), {
    discardOn: String(route.page),
  });
  const hasFilters = Boolean(route.q.trim()) || route.standing !== "all";
  const peeked = route.peek ? devices.find((device) => deviceKey(device) === route.peek) : undefined;
  const peekIndex = peeked ? devices.indexOf(peeked) : -1;
  const open = (key: string | null) => onNavigate({ peek: key }, { replace: route.peek !== null, settled: true });
  const hasMore = data ? data.page * data.pageSize < data.total : false;
  const countText = data
    ? data.total > devices.length
      ? t("deviceList.shown", { total: inlineCount(data.total), shown: inlineCount(devices.length) })
      : t("deviceList.total", { count: data.total, value: inlineCount(data.total) })
    : undefined;
  const incomplete = incompleteSources(data?.sources ?? []);
  const showStanding = (standing: DeviceFilter) => ({
    href: peopleHref({ tab: "devices", standing }),
    isCurrent: route.standing === standing,
    onClick: (event: React.MouseEvent) => {
      if (!isPlainLinkClick(event)) return;
      event.preventDefault();
      onNavigate({ ...FIRST_PAGE, q: "", standing });
    },
  });

  const rows: DeviceRow[] = devices.map((device) => ({ ...device, deviceKey: deviceKey(device) }));
  const columns: TableColumn<DeviceRow>[] = [{
    key: "device",
    header: t("deviceList.device"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (device) => (
      <RowSummary
        title={(
          <Link
            href={peopleHref({ ...route, peek: deviceKey(device) })}
            aria-current={route.peek === deviceKey(device) ? "true" : undefined}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              open(deviceKey(device));
            }}
          >
            <bdi>{deviceName(device)}</bdi>
          </Link>
        )}
        status={<DeviceSettingsMark device={device} />}
        statusSize="long"
        columns={[
          { key: "owner", size: "person", content: device.owner ? <PersonCell person={device.owner} label={ownerFact(device)} /> : ownerFact(device) },
          { key: "os", size: "text", content: osText(device) },
          { key: "source", size: "short", content: device.source },
          { key: "seen", size: "date", content: seenFact(device) },
        ]}
        meta={<InlineFacts items={[ownerFact(device), osText(device), device.source]} />}
        date={narrow ? undefined : seenFact(device)}
      />
    ),
  }];

  const list = (
    <ContentStack key="devices">
      {data && data.summary.total > 0 && (
        <CountLinks
          aria-label={t("deviceList.devicesSummary")}
          items={[
            { id: "attention", label: <Text color="secondary">{t("deviceList.needsAttention")}</Text>, count: data.summary.attention, ...showStanding("attention") },
            { id: "partly_reported", label: <Text color="secondary">{t("deviceList.partlyReported")}</Text>, count: data.summary.partlyReported, ...showStanding("partly_reported") },
            { id: "not_reported", label: <Text color="secondary">{t("deviceList.nothingReported")}</Text>, count: data.summary.notReported, ...showStanding("not_reported") },
            { id: "unassigned", label: <Text color="secondary">{t("deviceList.noPerson")}</Text>, count: data.summary.unassigned, ...showStanding("unassigned") },
          ]}
        />
      )}
      <FilterBar
        committedSearch={route.q}
        label={t("deviceList.filterDevices")}
        count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
      >
        <TextInput
          label={t("deviceList.searchDevices")}
          isLabelHidden
          placeholder={t("deviceList.searchDevices")}
          type="search"
          startIcon="search"
          enterKeyHint="search"
          value={searchBox.draft}
          onChange={searchBox.onChange}
          onKeyDown={searchBox.onKeyDown}
        />
        <FilterSelector
          label={t("deviceList.standing")}
          isLabelHidden
          options={STANDING_OPTIONS}
          value={route.standing}
          defaultValue="all"
          onChange={(value) => onNavigate({
            standing: DEVICE_FILTERS.includes(value as DeviceFilter) ? value as DeviceFilter : "all", ...FIRST_PAGE,
          })}
        />
      </FilterBar>

      {incomplete.length > 0 && (
        <Banner status="warning"
          title={t("deviceList.syncIncomplete", { sources: labels(incomplete) })}
          description={incompleteText(incomplete)} />
      )}
      {query.isError && data && (
        <PageFailure kind="refresh" title={t("deviceList.couldNotRefreshDevices")} loadedAt={query.dataUpdatedAt || undefined}
          isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
      )}
      {query.isPending ? (
        <RegionSkeleton label={t("deviceList.loadingDevices")} rows={6} />
      ) : query.isError && !data ? (
        <PageFailure kind="load" title={t("deviceList.couldNotLoadDevices")} isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : devices.length === 0 ? (
        hasFilters ? (
          <EmptyState
            variant="no-results"
            action={<Button label={t("deviceList.clearFilters")} variant="secondary"
              onClick={() => onNavigate({ q: "", standing: "all", ...FIRST_PAGE })} />}
          >
            {t("deviceList.noDevicesMatchTheFilters")}
          </EmptyState>
        ) : (
          <EmptyState variant="first-use" hint={(
            <Trans ns="people" i18nKey="deviceList.connectDevices"
              components={{ connection: <TextLink href={workspaceHref("connectors")}>{null}</TextLink> }} />
          )}>
            {t("deviceList.emptyTitle")}
          </EmptyState>
        )
      ) : (
        <RegisterTable
          kind="records"
          aria-label={t("deviceList.devices")}
          data={rows}
          idKey="deviceKey"
          columns={columns}
          isOneColumnList
          pagination={(
            <RecordPages label={t("deviceList.devicePages")} page={route.page} hasMore={hasMore} isDisabled={query.isFetching}
              pageSize={data?.pageSize} itemCount={devices.length}
              onChange={(page) => onNavigate({ page, peek: null }, { settled: true })} />
          )}
        />
      )}

      {hasFilters && data && !query.isPlaceholderData && (
        <FilterFooter total={data.summary.total} matching={data.total}
          onClear={devices.length ? () => onNavigate({ q: "", standing: "all", ...FIRST_PAGE }) : undefined} />
      )}
      <OverlayPresence value={route.peek}>
        {() => (
          <DevicePeek
            device={peeked}
            loading={query.isPending}
            onClose={() => open(null)}
            onPrevious={peekIndex > 0 ? () => open(deviceKeyAt(devices, peekIndex - 1)) : undefined}
            onNext={peekIndex >= 0 && peekIndex < devices.length - 1 ? () => open(deviceKeyAt(devices, peekIndex + 1)) : undefined}
            hasNavigation={peekIndex >= 0 && devices.length > 1}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
  return <>{statementsFirst ? [stated, list] : [list, stated]}</>;
}

function deviceKeyAt(devices: PostureDevice[], index: number): string | null {
  const device = devices[index];
  return device ? deviceKey(device) : null;
}

/** Disk encryption as the device manager's own check decides it, or why it does not count. */
function EncryptionValue({ device }: { device: PostureDevice }) {
  const { t } = useTranslation("people");
  if (device.diskEncrypted === true) return <StatusMark form="done" label={t("deviceList.encrypted")} />;
  if (device.diskEncrypted === false) return <StatusMark form="attention" label={t("deviceList.notEncrypted")} />;
  return <Text color="secondary">{t("deviceList.notDecided", { source: device.source })}</Text>;
}

/** Why a setting has no value: it waits for the tests' settings, its report is too old, or the device manager left it out. */
function missingReason(device: PostureDevice, setting: DeviceSetting) {
  if (device.leftOut.includes(setting)) return "deviceList.leftOut";
  if (device.needsSetup.includes(setting)) return "deviceList.needsSetup";
  if (device.outdated.includes(setting)) return "deviceList.reportTooOld";
  return device.standing === "partly_reported" && device.reportable.includes(setting) ? "deviceList.reportMissing" : "deviceList.noReport";
}

/** One of the other settings: met, not met, or why it is unknown. */
function SettingValue({ device, setting, value, met, unmet }: {
  device: PostureDevice;
  setting: DeviceSetting;
  value: boolean | null;
  met: string;
  unmet: string;
}) {
  const { t } = useTranslation("people");
  if (value === null) return <Text color="secondary">{t(missingReason(device, setting), { source: device.source })}</Text>;
  return <StatusMark form={value ? "done" : "attention"} label={value ? met : unmet} />;
}

function DevicePeek({
  device,
  loading,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
}: {
  device: PostureDevice | undefined;
  loading: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation: boolean;
}) {
  const { t } = useTranslation("people");
  return (
    <PeekPanel
      title={device ? deviceName(device) : t("deviceList.device")}
      subtitle={device?.source}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={device ? deviceKey(device) : undefined}
    >
      {loading ? (
        <RegionSkeleton label={t("deviceList.loadingDevice")} rows={4} />
      ) : !device ? (
        <PageFailure kind="denied" title={t("deviceList.deviceMissing")}
          description={t("deviceList.searchForItOrClearTheFilters")} />
      ) : (
        <>
          <ContentStack>
            <Facts placement="peek">
              <MetadataListItem label={t("deviceList.diskEncryption")}>
                <EncryptionValue device={device} />
              </MetadataListItem>
              <MetadataListItem label={t("deviceList.screenLock")}>
                <SettingValue device={device} setting="screen_lock" value={device.screenLock} met={t("deviceList.asRequired")} unmet={t("deviceList.notAsRequired")} />
              </MetadataListItem>
              {(device.firewall !== null || hasFirewallAndAntivirus(device)) && (
                <MetadataListItem label={t("deviceList.firewall")}>
                  <SettingValue device={device} setting="firewall" value={device.firewall} met={t("deviceList.on")} unmet={t("deviceList.off")} />
                </MetadataListItem>
              )}
              {(device.antivirus !== null || hasFirewallAndAntivirus(device)) && (
                <MetadataListItem label={t("deviceList.antivirus")}>
                  <SettingValue device={device} setting="antivirus" value={device.antivirus} met={t("deviceList.asRequired")} unmet={t("deviceList.notAsRequired")} />
                </MetadataListItem>
              )}
              <MetadataListItem label={t("deviceList.person")}>
                {device.owner
                  ? <Person person={device.owner} secondary={device.owner.email} />
                  : device.userNamed
                    ? <Text>{t("deviceList.unmatchedEmail")}</Text>
                    : <Text>{t("deviceList.noUser", { source: device.source })}</Text>}
              </MetadataListItem>
              <MetadataListItem label={t("deviceList.operatingSystem")}>
                <Text>{osText(device)}</Text>
              </MetadataListItem>
              {device.serialNumber && (
                <MetadataListItem label={t("deviceList.serialNumber")}>
                  <Identifier value={device.serialNumber} label={t("deviceList.serialNumberLabel")} />
                </MetadataListItem>
              )}
              {device.lastSeenAt && (
                <MetadataListItem label={t("deviceList.lastSeen")}>
                  <DateText value={device.lastSeenAt} withTime />
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>
          {!device.sourceComplete && (
            <PeekBlock title={t("panelSections.lastSync")}>
              <Text>{t("deviceList.excludedDevice", { source: device.source })}</Text>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
