import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { personInSentence } from "../program-scope/ScopeRecords";
import { workspaceHref } from "../routes/paths";
import { ASSET_DESCRIPTION_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  DetailRegion,
  Facts,
  ItemLines,
  Page,
  PageFailure,
  PageHeaderMenu,
  Rows,
  TimelineEntry,
  useTabPanelIds,
  type FactItem,
  type TimelineChange,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { OwnerField } from "../ui/people/OwnerField";
import { NO_OWNER_LABEL } from "../ui/Person";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { ClassificationField, ScopeEntryField, useAssetWrite } from "./AssetFields";
import { assetKindText, AssetStateText } from "./AssetsPage";
import { useAssetCacheSync, useAssetDetail } from "./queries";
import {
  assetsBackHref,
  buildAssetRecordSearch,
  parseAssetRecordRoute,
  type AssetTab,
} from "./route";
import {
  eventLabel,
  isManual,
  retireAsset,
  sourceLabel,
  stateLabels,
  tagProblem,
  updateAsset,
  type Asset,
  type AssetDetail,
  type AssetEvent,
  type AssetState,
  scopeText,
  scopedOnGitHub,
} from "./transport";

type Task = "scope" | "classification" | "description" | "review" | "retire";


function Classification({ tags }: { tags: readonly string[] }) {
  return tags.length > 0 ? <Text>{tags.join(", ")}</Text> : <Text color="secondary">No tags</Text>;
}

/** A value the provider reports, as text: a flag reads Yes or No, and a list its items. */
function detailText(value: unknown): string | null {
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "string") return value.trim() || null;
  if (typeof value === "number") return value.toLocaleString("en");
  if (Array.isArray(value)) {
    const items = value.map(detailText).filter((item): item is string => item !== null);
    return items.length > 0 ? items.join(", ") : null;
  }
  return null;
}

/** `serialNumber` reads `Serial number`. */
function detailLabel(key: string): string {
  const words = key.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replaceAll("_", " ").toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function field(side: AssetEvent["before"], key: string): unknown {
  return side && typeof side === "object" ? (side as Record<string, unknown>)[key] : undefined;
}

function tagsOf(value: unknown): string {
  return Array.isArray(value) && value.length > 0 ? value.join(", ") : "No tags";
}

function stateOf(value: unknown): string | undefined {
  return typeof value === "string" && value in stateLabels ? stateLabels[value as AssetState] : undefined;
}

/** The fields one history entry changed, with their old and new values where the entry carries them. */
function eventChanges(event: AssetEvent): TimelineChange[] {
  const { before, after } = event;
  switch (event.event) {
    case "renamed":
      return [{ key: "name", label: "Name", before: String(field(before, "name") ?? ""), after: String(field(after, "name") ?? "") }];
    case "classified":
      return [{
        key: "classification",
        label: "Classification",
        before: tagsOf(field(before, "classification")),
        after: tagsOf(field(after, "classification")),
      }];
    case "review_scheduled": {
      const was = field(before, "reviewDueOn");
      const now = field(after, "reviewDueOn");
      return typeof now === "string"
        ? [{ key: "review", label: "Next review", before: typeof was === "string" ? <DateText value={was} /> : undefined, after: <DateText value={now} /> }]
        : [];
    }
    case "described": {
      const now = field(after, "description");
      return [{
        key: "description",
        label: "Description",
        before: typeof field(before, "description") === "string" ? String(field(before, "description")) : undefined,
        after: typeof now === "string" && now ? now : "No description",
        isProse: true,
      }];
    }
    case "not_seen":
    case "removed":
    case "returned":
    case "retired": {
      const was = stateOf(field(before, "state"));
      const now = stateOf(field(after, "state"));
      return now ? [{ key: "state", label: "State", before: was, after: now }] : [];
    }
    default:
      return [];
  }
}

/**
 * Where the asset sits in the program's scope. A GitHub repository's scope is its decision on the GitHub repositories
 * screen: an out-of-scope one shows the reason given there, and an undecided one links to where it is decided, for a member who may open that screen.
 */
function ScopeFact({ asset, access }: { asset: Asset; access: WorkspaceAccess }) {
  if (asset.scopeEntry) return <Text>{asset.scopeEntry.name}</Text>;
  const reason = asset.connectorScope?.decision === "out_of_scope" ? asset.connectorScope.reason : null;
  const decideOnGitHub = scopedOnGitHub(asset) && !asset.connectorScope && !lacksViewCapability(access, "github");
  if (!reason && !decideOnGitHub) return <Text color="secondary">{scopeText(asset)}</Text>;
  return (
    <ItemLines
      lead={<Text color="secondary">{scopeText(asset)}</Text>}
      supporting={reason ?? undefined}
      body={decideOnGitHub ? <Link href={workspaceHref("github")} hasUnderline>Decide on GitHub</Link> : undefined}
    />
  );
}

function History({ asset, history }: { asset: Asset; history: readonly AssetEvent[] }) {
  if (history.length === 0) {
    return <EmptyState
        isCompact
        headingLevel={2}
        title="No history yet"
        description="Changes to this asset will appear here."
      />;
  }
  const source = sourceLabel(asset);
  return (
    <Rows aria-label="History">
      {history.map((event) => (
        <TimelineEntry
          key={event.id}
          title={eventLabel(event.event)}
          meta={[
            event.member ? personInSentence(event.member) : source,
            <DateText key="at" value={event.at} withTime />,
          ]}
          changes={eventChanges(event)}
        />
      ))}
    </Rows>
  );
}

function Details({ asset }: { asset: Asset }) {
  const source = sourceLabel(asset);
  const reported: FactItem[] = Object.entries(asset.details ?? {})
    .map(([key, value]) => ({ key, text: detailText(value) }))
    .filter((item): item is { key: string; text: string } => item.text !== null)
    .map(({ key, text }) => ({ label: detailLabel(key), value: text }));
  const identity: FactItem[] = [
    { label: "Source", value: source ?? "Recorded by hand" },
    ...(asset.providerId ? [{ label: `${source ?? "Provider"} ID`, value: <Identifier value={asset.providerId} label={`${source ?? "provider"} ID`} /> }] : []),
    { label: source ? "First listed" : "Recorded", value: <DateText value={asset.firstSeenAt} /> },
    ...(source ? [{ label: "Last listed", value: <DateText value={asset.lastSeenAt} withTime /> }] : []),
  ];
  return (
    <ContentStack>
      {asset.description && (
        <DetailRegion title="Description">
          <WrittenText as="p" dir="auto">{asset.description}</WrittenText>
        </DetailRegion>
      )}
      <DetailRegion title="Source">
        <Facts placement="pane" aria-label="Source" items={identity} />
      </DetailRegion>
      {reported.length > 0 && (
        <DetailRegion title={`What ${source ?? "the source"} reports`}>
          <Facts placement="pane" aria-label={`What ${source ?? "the source"} reports`} items={reported} />
        </DetailRegion>
      )}
    </ContentStack>
  );
}

/** One fact changed in a `FormDialog` (DESIGN.md 1.8): the scope entry, the tags, the description or the review date. */
function TaskDialog({ task, asset, access, onClose, onSaved, onStale, onAccessChange }: {
  task: Exclude<Task, "retire">;
  asset: Asset;
  access: WorkspaceAccess;
  onClose: () => void;
  onSaved: (detail: AssetDetail, message: string) => void;
  onStale: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const write = useAssetWrite(onAccessChange, { onStale });
  const [scopeEntryId, setScopeEntryId] = useState(asset.scopeEntry?.id ?? null);
  const [tags, setTags] = useState<string[]>(asset.classification);
  const [description, setDescription] = useState(asset.description ?? "");
  const [reviewDueOn, setReviewDueOn] = useState<string | null>(asset.reviewDueOn ?? null);

  const titles: Record<typeof task, string> = {
    scope: "Change scope entry",
    classification: "Change classification",
    description: "Edit description",
    review: "Change review date",
  };
  const dirty = task === "scope" ? scopeEntryId !== (asset.scopeEntry?.id ?? null)
    : task === "classification" ? tags.join("\n") !== asset.classification.join("\n")
      : task === "description" ? description.trim() !== (asset.description ?? "")
        : reviewDueOn !== (asset.reviewDueOn ?? null);
  const problem = task === "classification" ? tagProblem(tags)
    : task === "description" && [...description.trim()].length > ASSET_DESCRIPTION_MAX
      ? `Keep the description to ${ASSET_DESCRIPTION_MAX.toLocaleString("en")} characters.`
      : task === "review" && !reviewDueOn ? "Choose when it is reviewed next." : null;

  function submit() {
    if (problem || !dirty) return;
    const change = task === "scope" ? { scopeEntryId }
      : task === "classification" ? { classification: tags }
        : task === "description" ? { description: description.trim() || null }
          : { reviewDueOn };
    void write.run((_requestId, signal) => updateAsset(access, asset, change, signal), (detail) => {
      const messages: Record<typeof task, string> = {
        scope: "Scope entry changed",
        classification: "Classification changed",
        description: "Description saved",
        review: "Review date changed",
      };
      onSaved(detail, messages[task]);
    });
  }

  return (
    <FormDialog
      title={titles[task]}
      isOpen
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Save"
      isSubmitting={write.busy}
      isDirty={dirty}
      isSubmitDisabled={Boolean(problem) || !dirty}
      disabledReason={problem ?? (dirty ? undefined : "Make a change to save.")}
      error={write.error || undefined}
    >
      {task === "scope" && (
        <ScopeEntryField access={access} value={scopeEntryId} onChange={setScopeEntryId} isDisabled={write.busy}
          onAccessChange={onAccessChange} />
      )}
      {task === "classification" && <ClassificationField value={tags} onChange={setTags} isDisabled={write.busy} />}
      {task === "description" && (
        <TextArea label="Description" isOptional rows={4} value={description} onChange={setDescription} isDisabled={write.busy} />
      )}
      {task === "review" && (
        <DateField label="Next review" value={toDateValue(reviewDueOn ?? "")}
          onChange={(value) => setReviewDueOn(value ?? null)} isDisabled={write.busy} isRequired />
      )}
    </FormDialog>
  );
}

function RetireDialog({ asset, access, onClose, onSaved, onStale, onAccessChange }: {
  asset: Asset;
  access: WorkspaceAccess;
  onClose: () => void;
  onSaved: (detail: AssetDetail, message: string) => void;
  onStale: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const write = useAssetWrite(onAccessChange, { kind: "retire", onStale });
  return (
    <ConfirmDialog
      isOpen
      onClose={onClose}
      title={`Retire ${asset.name}?`}
      description={isManual(asset)
        ? "The program stops covering this system. Its history stays."
        : `The program stops covering it, and ${sourceLabel(asset)} listing it again does not bring it back. Its history stays.`}
      actionLabel="Retire"
      actionVariant="destructive"
      isBusy={write.busy}
      error={write.error || undefined}
      onConfirm={() => void write.run(
        (_requestId, signal) => retireAsset(access, asset, signal),
        (detail) => onSaved(detail, `${detail.asset.name} retired`),
      )}
    />
  );
}

/**
 * One asset's record page (`/connectors/assets/<id>`): DESIGN.md pattern 1, record page. Its facts with the owner
 * changed in place, the other decisions in the header's "..." menu, each in a one-field dialog, and the history and
 * the provider's details as tabs.
 */
export function AssetRecordPage({ access, assetId, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  assetId: string;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = parseAssetRecordRoute(search);
  const detail = useAssetDetail(access, assetId, onAccessChange);
  const sync = useAssetCacheSync(access);
  const toast = useActionToast();
  const host = usePageHostContext();
  const heading = useRef<HTMLHeadingElement>(null);
  const { tabId, panelId } = useTabPanelIds<AssetTab>();
  const [task, setTask] = useState<Task | null>(null);
  const asset = detail.data?.asset;
  useRecordTitle(asset?.name);
  const loadedId = asset?.id;
  useEffect(() => { if (loadedId) heading.current?.focus(); }, [loadedId]);

  const backHref = assetsBackHref(route.from);
  const crumbs = (
    <Breadcrumbs label="Asset navigation">
      <BreadcrumbItem href={backHref}>Assets</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{asset?.name ?? "Asset"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.notFound) {
    return (
      <Page type="record" title="Asset" breadcrumbs={crumbs}>
        <RecordNotFound title="Asset not found" back={{ href: backHref, label: "Back to assets" }} />
      </Page>
    );
  }
  if (!asset) {
    if (detail.isError) {
      return (
        <Page type="record" title="Asset" breadcrumbs={crumbs}>
          <PageFailure kind="load" title="The asset could not be loaded." onRetry={detail.retry} />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs areaBreadcrumbs={host?.areaBreadcrumbs} screenBreadcrumbs={crumbs} />
          <PageSkeleton kind="record" label="Loading asset" />
        </ContentStack>
      </Page>
    );
  }

  const retired = asset.state === "retired";
  const manual = isManual(asset);
  const saved = (next: AssetDetail, message?: string) => {
    sync(next);
    setTask(null);
    if (message) toast.done(message);
  };

  const menu: MoreMenuProps["items"] = retired ? [] : [
    // A repository's scope is the decision on the GitHub screen, so it is not changed here.
    ...(scopedOnGitHub(asset) ? [] : [{ label: "Change scope entry", onClick: () => setTask("scope") }]),
    { label: "Change classification", onClick: () => setTask("classification") },
    ...(manual
      ? [
        { label: "Edit description", onClick: () => setTask("description") },
        { label: "Change review date", onClick: () => setTask("review") },
      ]
      : []),
    { type: "divider" as const },
    { label: "Retire", variant: "destructive" as const, onClick: () => setTask("retire") },
  ];

  const facts = (
    <Facts
      placement="page"
      aria-label="Asset summary"
      items={[
        { label: "Kind", value: assetKindText(asset) },
        {
          label: "Owner",
          value: (
            <OwnerField
              access={access}
              owner={asset.owner ?? null}
              canChange={!retired}
              emptyLabel={NO_OWNER_LABEL}
              onSave={async (ownerMemberId) => {
                // OwnerField confirms the change itself.
                saved(await updateAsset(access, asset, { ownerMemberId }, withRequestTimeout(new AbortController().signal)));
              }}
              onReload={detail.retry}
              onAuthFailure={onAccessChange}
            />
          ),
        },
        {
          label: "Scope entry",
          value: <ScopeFact asset={asset} access={access} />,
        },
        { label: "Classification", value: <Classification tags={asset.classification} /> },
        manual
          ? { label: "Next review", value: asset.reviewDueOn ? <DateText value={asset.reviewDueOn} /> : <Text color="secondary">No date</Text> }
          : { label: "Last listed", value: <DateText value={asset.lastSeenAt} /> },
      ]}
    />
  );

  const tabs = (
    <TabList
      role="tablist"
      value={route.tab}
      onChange={(value) => onNavigateSearch(
        buildAssetRecordSearch(asset.id, { ...route, tab: value === "details" ? "details" : "history" }),
        { replace: true },
      )}
      aria-label="Asset sections"
    >
      <Tab id={tabId("history")} panelId={panelId("history")} value="history" label="History" />
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label="Details" />
    </TabList>
  );

  const notice = detail.isError ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title="The asset could not be refreshed."
      description="Showing the last loaded record."
      onRetry={detail.retry}
    />
  ) : undefined;

  let overlay: ReactNode = null;
  if (task === "retire") {
    overlay = <RetireDialog asset={asset} access={access} onClose={() => setTask(null)} onSaved={saved} onStale={detail.retry} onAccessChange={onAccessChange} />;
  } else if (task) {
    overlay = (
      <TaskDialog key={task} task={task} asset={asset} access={access} onClose={() => setTask(null)} onSaved={saved} onStale={detail.retry}
        onAccessChange={onAccessChange} />
    );
  }

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title={asset.name}
      status={asset.state === "active" ? undefined : <AssetStateText state={asset.state} />}
      headingRef={heading}
      secondaryActions={menu.length > 0 ? <PageHeaderMenu label={`More actions for ${asset.name}`} items={menu} /> : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(route.tab), labelledBy: tabId(route.tab) }}
      facts={facts}
      notice={notice}
      isBusy={detail.isFetching}
      overlays={overlay}
    >
      {route.tab === "history"
        ? <History asset={asset} history={detail.data?.history ?? []} />
        : <Details asset={asset} />}
    </Page>
  );
}

export default AssetRecordPage;
