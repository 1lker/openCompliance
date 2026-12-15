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
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { DEVICE_FILTERS, deviceKey, type DeviceFilter, type DeviceSource, type PostureDevice } from "./devicesTransport";
import { devicesPageQuery } from "./queries";
import { peopleHref, type PeopleRoute } from "./route";

const FIRST_PAGE = { page: 1, peek: null } as const;

type DeviceRow = PostureDevice & { deviceKey: string };

const STANDING_OPTIONS: { value: DeviceFilter; label: string }[] = [
  { value: "all", label: "Every device" },
  { value: "attention", label: "Needs attention" },
  { value: "meets", label: "Meets checks" },
  { value: "not_reported", label: "Nothing reported" },
  { value: "unassigned", label: "No person" },
];

const platformLabels: Record<PostureDevice["platform"], string> = {
  macos: "macOS",
  windows: "Windows",
  linux: "Linux",
  ios: "iOS",
  ipados: "iPadOS",
  android: "Android",
  chromeos: "ChromeOS",
  other: "Other OS",
};

/** The security settings a device manager may report, in the order a reader checks them. */
const CHECKS = [
  { key: "diskEncrypted", label: "Disk encryption", met: "Encrypted", unmet: "Not encrypted" },
  { key: "firewallEnabled", label: "Firewall", met: "On", unmet: "Off" },
  { key: "screenLockEnabled", label: "Screen lock", met: "On", unmet: "Off" },
  { key: "antivirusActive", label: "Antivirus", met: "Running", unmet: "Not running" },
] as const satisfies readonly { key: keyof PostureDevice; label: string; met: string; unmet: string }[];

/** `macOS 15.2`, or the platform alone when the device manager reports no version. */
export function osText(device: PostureDevice): string {
  return device.osVersion ? `${platformLabels[device.platform]} ${device.osVersion}` : platformLabels[device.platform];
}

export function deviceName(device: PostureDevice): string {
  return device.name ?? device.serialNumber ?? device.deviceId;
}

/** The settings a device fails, as a reader names them: `Not encrypted`, `Firewall off`. */
function failedChecks(device: PostureDevice): string[] {
  return CHECKS.filter((check) => device[check.key] === false)
    .map((check) => check.key === "diskEncrypted" ? check.unmet : `${check.label} ${check.unmet.toLowerCase()}`);
}

/** The one mark worth noticing at the end of a device's title line: what it fails, or that it meets every check. */
export function DeviceStandingMark({ device }: { device: PostureDevice }) {
  if (device.standing === "attention") {
    const [first, ...rest] = failedChecks(device);
    return <StatusMark form="attention" label={first ?? "Needs attention"}
      detail={rest.length > 0 ? `${rest.length} more` : undefined} />;
  }
  if (device.standing === "meets") return <StatusMark form="done" label="Meets checks" />;
  return null;
}

function seenFact(device: PostureDevice) {
  return device.lastSeenAt ? <Fragment key="seen">Seen <DateText value={device.lastSeenAt} /></Fragment> : undefined;
}

function incompleteSources(sources: DeviceSource[]): DeviceSource[] {
  return sources.filter((source) => !source.complete);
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
  const narrow = useIsNarrow();
  const query = useQuery(devicesPageQuery(access, { q: route.q, standing: route.standing, person: null, page: route.page }));
  const data = query.data;
  const devices = data?.devices ?? [];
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
      ? `${devices.length} of ${data.total} devices`
      : `${data.total} ${data.total === 1 ? "device" : "devices"}`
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
    header: "Device",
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
        status={<DeviceStandingMark device={device} />}
        meta={<InlineFacts items={[device.owner?.displayName ?? "No person", osText(device), device.source]} />}
        date={seenFact(device)}
      />
    ),
  }];

  return (
    <ContentStack>
      {data && data.summary.total > 0 && (
        <CountLinks
          aria-label="Devices summary"
          items={[
            { id: "attention", label: <Text color="secondary">Needs attention</Text>, count: data.summary.attention, ...showStanding("attention") },
            { id: "meets", label: <Text color="secondary">Meets checks</Text>, count: data.summary.meets, ...showStanding("meets") },
            { id: "not_reported", label: <Text color="secondary">Nothing reported</Text>, count: data.summary.notReported, ...showStanding("not_reported") },
            { id: "unassigned", label: <Text color="secondary">No person</Text>, count: data.summary.unassigned, ...showStanding("unassigned") },
          ]}
        />
      )}
      <FilterBar
        label="Filter devices"
        count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
      >
        <TextInput
          label="Search devices"
          isLabelHidden
          placeholder="Search by device, serial, OS or person"
          type="search"
          enterKeyHint="search"
          value={searchBox.draft}
          onChange={searchBox.onChange}
          onKeyDown={searchBox.onKeyDown}
        />
        <FilterSelector
          label="Standing"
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
          title={`${incomplete.map((source) => source.label).join(", ")} could not read every device at the last sync.`}
          description="Its devices are shown as of their last full read, and none of them counts as meeting its checks." />
      )}
      {query.isError && data && (
        <PageFailure kind="refresh" title="Could not refresh devices." loadedAt={query.dataUpdatedAt || undefined}
          isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
      )}
      {query.isPending ? (
        <RegionSkeleton label="Loading devices" rows={6} />
      ) : query.isError && !data ? (
        <PageFailure kind="load" title="Could not load devices." isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : devices.length === 0 ? (
        hasFilters ? (
          <EmptyState
            variant="no-results"
            action={<Button label="Clear filters" variant="ghost"
              onClick={() => onNavigate({ q: "", standing: "all", ...FIRST_PAGE })} />}
          >
            No devices match the filters.
          </EmptyState>
        ) : (
          <EmptyState variant="first-use">
            Connect Fleet, Intune, Jamf Pro, Kandji or JumpCloud on{" "}
            <Link href={workspaceHref("connectors")} hasUnderline>Connectors</Link>, and each person&apos;s devices
            appear here with the disk encryption their device manager reports.
          </EmptyState>
        )
      ) : (
        <RegisterTable
          kind="records"
          aria-label="Devices"
          data={rows}
          idKey="deviceKey"
          columns={columns}
          isOneColumnList
          pagination={(
            <RecordPages label="Device pages" page={route.page} hasMore={hasMore} isDisabled={query.isFetching}
              pageSize={data?.pageSize} itemCount={devices.length}
              onChange={(page) => onNavigate({ page, peek: null }, { settled: true })} />
          )}
        />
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
}

function deviceKeyAt(devices: PostureDevice[], index: number): string | null {
  const device = devices[index];
  return device ? deviceKey(device) : null;
}

function CheckValue({ value, met, unmet }: { value: boolean; met: string; unmet: string }) {
  return value ? <StatusMark form="done" label={met} /> : <StatusMark form="attention" label={unmet} />;
}

/** The settings a device manager does not report, in a reader's words: `the firewall, screen lock or antivirus`. */
function unreportedText(device: PostureDevice): string | null {
  const names = CHECKS.filter((check) => device[check.key] === null)
    .map((check) => check.key === "diskEncrypted" ? "disk encryption" : check.label.toLowerCase());
  if (names.length === 0) return null;
  const listed = names.length === 1 ? names[0] : `${names.slice(0, -1).join(", ")} or ${names[names.length - 1]}`;
  return `${device.source} does not report ${listed} for this device.`;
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
  const unreported = device ? unreportedText(device) : null;
  return (
    <PeekPanel
      title={device ? deviceName(device) : "Device"}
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
        <RegionSkeleton label="Loading device" rows={4} />
      ) : !device ? (
        <PageFailure kind="denied" title="This device is not on this page of the list."
          description="Search for it, or clear the filters." />
      ) : (
        <>
          <ContentStack>
            <Facts placement="peek">
              <MetadataListItem label="Person">
                {device.owner
                  ? <Person person={device.owner} secondary={device.owner.email} />
                  : <Text>No person in People uses this device&apos;s email</Text>}
              </MetadataListItem>
              {CHECKS.map((check) => {
                const value = device[check.key];
                return value === null ? null : (
                  <MetadataListItem key={check.key} label={check.label}>
                    <CheckValue value={value} met={check.met} unmet={check.unmet} />
                  </MetadataListItem>
                );
              })}
              <MetadataListItem label="Operating system">
                <Text>{osText(device)}</Text>
              </MetadataListItem>
              {device.serialNumber && (
                <MetadataListItem label="Serial number">
                  <Identifier value={device.serialNumber} label="serial number" />
                </MetadataListItem>
              )}
              {device.lastSeenAt && (
                <MetadataListItem label="Last seen">
                  <DateText value={device.lastSeenAt} withTime />
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>
          {!device.sourceComplete && (
            <PeekBlock>
              <Text>{device.source} could not read every device at the last sync, so this device does not count as meeting its checks.</Text>
            </PeekBlock>
          )}
          {unreported && (
            <PeekBlock>
              <Text color="secondary">{unreported}</Text>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
