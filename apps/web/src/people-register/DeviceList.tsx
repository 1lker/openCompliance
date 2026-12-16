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
import { Person, personFact } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { DEVICE_FILTERS, deviceKey, type DeviceFilter, type DeviceSource, type PostureDevice } from "./devicesTransport";
import { devicesPageQuery } from "./queries";
import { peopleHref, type PeopleRoute } from "./route";
import { TextLink } from "../ui/layout/TextLink";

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

/** The device managers that keep their devices as of the last full read when a sync is incomplete; the others list none. */
const KEEPS_LAST_FULL_READ: readonly PostureDevice["provider"][] = ["fleet", "kandji"];

/** `macOS 15.2`, or the platform alone when the device manager reports no version. */
export function osText(device: PostureDevice): string {
  return device.osVersion ? `${platformLabels[device.platform]} ${device.osVersion}` : platformLabels[device.platform];
}

/** The device's name, else its serial number; a device the manager names neither way is an unnamed device. */
export function deviceName(device: PostureDevice): string {
  return device.name ?? device.serialNumber ?? "Unnamed device";
}

/** The one mark worth noticing at the end of a device's title line: that its disk is not encrypted; nothing otherwise. */
export function DeviceStandingMark({ device }: { device: PostureDevice }) {
  return device.standing === "attention" ? <StatusMark form="attention" label="Not encrypted" /> : null;
}

/** Who uses a device, as one fact on its meta line. */
function ownerFact(device: PostureDevice): string {
  return device.owner ? personFact(device.owner) : "No person";
}

function seenFact(device: PostureDevice) {
  return device.lastSeenAt ? <Fragment key="seen">Seen <DateText value={device.lastSeenAt} /></Fragment> : undefined;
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
    kept.length > 0 && `Devices of ${labels(kept)} are shown as of the last full read and do not count as meeting their checks.`,
    dropped.length > 0 && `Devices of ${labels(dropped)} are not listed until a full read.`,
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
        meta={<InlineFacts items={[ownerFact(device), osText(device), device.source]} />}
        date={narrow ? undefined : seenFact(device)}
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
          placeholder="Search devices"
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
          title={`${labels(incomplete)} could not read every device at the last sync.`}
          description={incompleteText(incomplete)} />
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
            action={<Button label="Clear filters" variant="secondary"
              onClick={() => onNavigate({ q: "", standing: "all", ...FIRST_PAGE })} />}
          >
            No devices match the filters.
          </EmptyState>
        ) : (
          <EmptyState variant="first-use">
            Connect Fleet, Intune, Jamf Pro, Kandji or JumpCloud on{" "}
            <TextLink href={workspaceHref("connectors")}>Connectors</TextLink>, and each person&apos;s devices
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

/** Disk encryption as the device manager's own check decides it, or why it does not count. */
function EncryptionValue({ device }: { device: PostureDevice }) {
  if (device.diskEncrypted === true) return <StatusMark form="done" label="Encrypted" />;
  if (device.diskEncrypted === false) return <StatusMark form="attention" label="Not encrypted" />;
  return <Text color="secondary">Not decided by {device.source}&apos;s disk encryption check</Text>;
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
              <MetadataListItem label="Disk encryption">
                <EncryptionValue device={device} />
              </MetadataListItem>
              <MetadataListItem label="Person">
                {device.owner
                  ? <Person person={device.owner} secondary={device.owner.email} />
                  : device.userNamed
                    ? <Text>No person in People uses this device&apos;s email</Text>
                    : <Text>{device.source} names no user for this device</Text>}
              </MetadataListItem>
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
            <PeekBlock title="Last sync">
              <Text>{device.source} could not read every device at the last sync, so this device does not count as meeting its checks.</Text>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
