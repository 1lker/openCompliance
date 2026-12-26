import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";
import { personInSentence } from "../program-scope/ScopeRecords";
import RiskAssetLinks from "../risk-register/RiskAssetLinks";
import { riskRecordHref } from "../risk-register/route";
import { workspaceHref } from "../routes/paths";
import { ASSET_DESCRIPTION_MAX } from "../shared/limits";
import { mergeSavedChanges, RecordChangedError, type SavedChange, type SavedField } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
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
  Timeline,
  TimelineEntry,
  useTabPanelIds,
  type FactItem,
  type TimelineChange,
} from "../ui/layout";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { OwnerField } from "../ui/people/OwnerField";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { AssetOutcome } from "./AssetOutcome";
import { AssetTestsDialog, canLeaveOut, canTestAgain, TestsFact } from "./AssetTests";
import { ClassificationField, ScopeEntryField, useAssetWrite } from "./AssetFields";
import { AssetStateText } from "./AssetsPage";
import { useAssetCacheSync, useAssetDetail } from "./queries";
import {
  assetsBackHref,
  buildAssetRecordSearch,
  parseAssetRecordRoute,
  type AssetRecordRoute,
  type AssetTab,
} from "./route";
import {
  assetKindText,
  eventLabel,
  eventSign,
  isCloudSystem,
  isManual,
  retireAsset,
  sourceLabel,
  stateLabels,
  tagProblem,
  saveAssetChange,
  type Asset,
  type AssetDetail,
  type AssetEvent,
  type AssetState,
  scopeText,
  scopedOnGitHub,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { useMissingInput } from "../ui/forms/useMissingInput";

type Task = "scope" | "classification" | "description" | "review" | "retire" | "leaveOut" | "testAgain";

function Classification({ tags }: { tags: readonly string[] }) {
  const { t } = useTranslation("incidents-actions-registers");
  return tags.length > 0 ? <Text>{tags.map(tag => t(`tag_${tag}`, { defaultValue: tag })).join(", ")}</Text> : <Text color="secondary">{t("noTags")}</Text>;
}

/** A value the provider reports, as text: a flag reads Yes or No, and a list its items. */
function detailText(value: unknown): string | null {
  if (typeof value === "boolean") return value ? translate("yes") : translate("no");
  if (typeof value === "string") return value.trim() || null;
  if (typeof value === "number") return formatCount(value);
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
  return Array.isArray(value) && value.length > 0 ? value.map(tag => translate(`tag_${tag}`, { defaultValue: tag })).join(", ") : translate("noTags");
}

function stateOf(value: unknown): string | undefined {
  return typeof value === "string" && value in stateLabels ? stateLabels[value as AssetState] : undefined;
}

/** The fields one history entry changed, with their old and new values where the entry carries them. */
function eventChanges(event: AssetEvent): TimelineChange[] {
  const { before, after } = event;
  switch (event.event) {
    case "renamed":
      return [{ key: "name", label: translate("name"), before: String(field(before, "name") ?? ""), after: String(field(after, "name") ?? "") }];
    case "classified":
      return [{
        key: "classification",
        label: translate("classification"),
        before: tagsOf(field(before, "classification")),
        after: tagsOf(field(after, "classification")),
      }];
    case "review_scheduled": {
      const was = field(before, "reviewDueOn");
      const now = field(after, "reviewDueOn");
      return typeof now === "string"
        ? [{ key: "review", label: translate("nextReview"), before: typeof was === "string" ? <DateText value={was} /> : undefined, after: <DateText value={now} /> }]
        : [];
    }
    case "described": {
      const now = field(after, "description");
      return [{
        key: "description",
        label: translate("description"),
        before: typeof field(before, "description") === "string" ? String(field(before, "description")) : undefined,
        after: typeof now === "string" && now ? now : translate("noDescription"),
        isProse: true,
      }];
    }
    case "not_seen":
    case "removed":
    case "returned":
    case "retired": {
      const was = stateOf(field(before, "state"));
      const now = stateOf(field(after, "state"));
      return now ? [{ key: "state", label: translate("state"), before: was, after: now }] : [];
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
  const { t } = useTranslation("incidents-actions-registers");
  if (asset.scopeEntry) return <Text>{asset.scopeEntry.name}</Text>;
  const reason = asset.connectorScope?.decision === "out_of_scope" ? asset.connectorScope.reason : null;
  const decideOnGitHub = scopedOnGitHub(asset) && !asset.connectorScope && !lacksViewCapability(access, "github");
  if (!reason && !decideOnGitHub) return <Text color="secondary">{scopeText(asset)}</Text>;
  return (
    <ItemLines
      lead={<Text color="secondary">{scopeText(asset)}</Text>}
      supporting={reason ?? undefined}
      body={decideOnGitHub ? <TextLink href={workspaceHref("github")}>{t("decideOnGitHub")}</TextLink> : undefined}
    />
  );
}

function History({ asset, history }: { asset: Asset; history: readonly AssetEvent[] }) {
  const { t } = useTranslation("incidents-actions-registers");
  if (history.length === 0) {
    return <EmptyState
        isCompact
        headingLevel={2}
        title={t("noHistoryYet")}
      />;
  }
  const source = sourceLabel(asset);
  return (
    <Timeline aria-label={t("history")}>
      {history.map((event) => (
        <TimelineEntry
          key={event.id}
          {...eventSign(event.event)}
          title={eventLabel(event.event, asset)}
          at={<DateText value={event.at} withTime />}
          by={[event.member ? personInSentence(event.member) : source]}
          changes={eventChanges(event)}
        >
          {event.risk && <TextLink href={riskRecordHref(event.risk.id)}>{event.risk.title}</TextLink>}
          {event.event === "left_out_of_tests" && <WrittenText as="p">{String(field(event.after, "reason") ?? "")}</WrittenText>}
        </TimelineEntry>
      ))}
    </Timeline>
  );
}

function Details({ access, asset, history }: { access: WorkspaceAccess; asset: Asset; history: readonly AssetEvent[] }) {
  const { t } = useTranslation("incidents-actions-registers");
  const source = sourceLabel(asset);
  const aws = asset.provider === "aws";
  const details: Record<string, unknown> = asset.details ?? {};
  const cloud = isCloudSystem(asset);
  const missing = cloud && asset.state === "not_seen" && history.find((event) => event.event === "not_seen");
  const labels = new Map([
    ["service", t("awsResourceType")], ["region", t("awsRegion")], ["ownerTag", t("awsOwnerTag")],
    ["tags", t("awsTags")], ["resourceId", t("awsResourceId")], ["ownerTagUnreadable", t("awsTagUnavailable")],
  ]);
  const reported: FactItem[] = Object.entries(details)
    .filter(([key]) => !cloud || (key !== "account" && key !== "accountName"))
    .map(([key, value]) => ({ key, text: aws && key === "service" && value === "RDS cluster" ? t("awsRdsCluster") : detailText(value) }))
    .filter((item): item is { key: string; text: string } => item.text !== null)
    .map(({ key, text }) => {
      const label = (cloud ? labels.get(key) : undefined) ?? detailLabel(key);
      return { label, value: cloud && key === "resourceId" ? <Identifier value={text} label={label} /> : text };
    });
  const connectorName = aws ? t("awsConnector") : source;
  const setupHref = canOpenProviderSetup(access, asset.provider)
    ? providerDisplay[asset.provider as ConnectorProvider].setup.href
    : null;
  const accountLabel = t(aws ? "awsAccount" : "cloudAccount");
  const idLabel = aws && asset.providerId?.startsWith("arn:") ? t("awsArn") : t("id", { value: source ?? translate("provider") });
  const identity: FactItem[] = [
    { label: t("source"), value: cloud && asset.provider
      ? <Mark inline kind="connector" id={asset.provider}>
          {setupHref ? <TextLink href={setupHref}>{connectorName}</TextLink> : connectorName}
        </Mark>
      : source ?? t("recordedByHand") },
    ...(cloud && typeof details.account === "string"
      ? [{ label: accountLabel, value: (
          <ItemLines
            lead={typeof details.accountName === "string" ? <Text>{details.accountName}</Text> : undefined}
            body={<Identifier value={details.account} label={accountLabel} />}
          />
        ) }] : []),
    ...(asset.providerId ? [{ label: idLabel, value: <Identifier value={asset.providerId} label={idLabel} /> }] : []),
    { label: source ? t("firstListed") : t("recorded"), value: <DateText value={asset.firstSeenAt} /> },
    ...(source ? [{ label: t("lastListed"), value: <DateText value={asset.lastSeenAt} withTime /> }] : []),
    ...(missing ? [{ label: t("awsMissingSince"), value: <DateText value={missing.at} withTime /> }] : []),
  ];
  return (
    <ContentStack>
      {asset.description && (
        <DetailRegion title={t("description")}>
          <WrittenText as="p" dir="auto">{asset.description}</WrittenText>
        </DetailRegion>
      )}
      <DetailRegion title={t("source")}>
        <Facts placement="pane" aria-label={t("source")} items={identity} />
      </DetailRegion>
      {reported.length > 0 && (
        <DetailRegion title={t("whatReports", { value: source ?? translate("theSource") })}>
          <Facts placement="pane" aria-label={t("whatReports", { value: source ?? translate("theSource") })} items={reported} />
        </DetailRegion>
      )}
    </ContentStack>
  );
}

/** The facts a `TaskDialog` changes, as its fields hold them. */
interface TaskDraft {
  scopeEntryId: string | null;
  tags: string[];
  description: string;
  reviewDueOn: string | null;
}

function taskDraft(asset: Asset): TaskDraft {
  return {
    scopeEntryId: asset.scopeEntry?.id ?? null,
    tags: asset.classification,
    description: asset.description ?? "",
    reviewDueOn: asset.reviewDueOn ?? null,
  };
}

/** One fact changed in a `FormDialog` (DESIGN.md 1.8): the scope entry, the tags, the description or the review date. */
function TaskDialog({ task, asset: current, access, onClose, onSaved, onStale, onAccessChange }: {
  task: Exclude<Task, "retire" | "leaveOut" | "testAgain">;
  asset: Asset;
  access: WorkspaceAccess;
  onClose: () => void;
  onSaved: (detail: AssetDetail, message: string) => void;
  onStale: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  // The asset as the dialog opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [asset, setAsset] = useState(current);
  const [draft, setDraft] = useState(() => taskDraft(current));
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const { scopeEntryId, tags, description, reviewDueOn } = draft;
  const write = useAssetWrite(onAccessChange, { onStale, onRecordChanged: showSavedChange });
  const edit = (change: Partial<TaskDraft>) => setDraft((previous) => ({ ...previous, ...change }));

  const titles: Record<typeof task, string> = {
    scope: t("changeScopeEntry"),
    classification: t("changeClassification"),
    description: t("editDescription"),
    review: t("changeReviewDate"),
  };
  const dirty = task === "scope" ? scopeEntryId !== (asset.scopeEntry?.id ?? null)
    : task === "classification" ? tags.join("\n") !== asset.classification.join("\n")
      : task === "description" ? description.trim() !== (asset.description ?? "")
        : reviewDueOn !== (asset.reviewDueOn ?? null);
  const problem = task === "classification" ? tagProblem(tags)
    : task === "description" && [...description.trim()].length > ASSET_DESCRIPTION_MAX
      ? t("keepTheDescriptionToCharacters", { limit: formatCount(ASSET_DESCRIPTION_MAX) })
      : task === "review" && !reviewDueOn ? t("chooseWhenItIsReviewedNext") : null;

  /** Brings the dialog up to date after a refused save: what the person entered stays beside what is saved now. */
  function showSavedChange(saved: Asset) {
    const fields: Record<typeof task, SavedField<TaskDraft>> = {
      scope: {
        key: "scopeEntryId",
        label: t("programScopeEntry"),
        show: (values) => (values.scopeEntryId === null ? t("notInScope")
          : values.scopeEntryId === saved.scopeEntry?.id ? saved.scopeEntry.name : null),
      },
      classification: { key: "tags", label: t("classification"), show: (values) => <Classification tags={values.tags} /> },
      description: { key: "description", label: t("description"), show: (values) => values.description || t("noDescription") },
      review: {
        key: "reviewDueOn",
        label: t("nextReview"),
        show: (values) => (values.reviewDueOn ? <DateText value={values.reviewDueOn} /> : t("noDate")),
      },
    };
    const merged = mergeSavedChanges(taskDraft(asset), taskDraft(saved), draft, [fields[task]]);
    setAsset(saved);
    setDraft(merged.draft);
    setSavedChanges(merged.changes);
  }

  function submit() {
    if (!dirty) return;
    setSavedChanges([]);
    const change = task === "scope" ? { scopeEntryId }
      : task === "classification" ? { classification: tags }
        : task === "description" ? { description: description.trim() || null }
          : { reviewDueOn };
    void write.run((_requestId, signal) => saveAssetChange(access, asset, change, signal), (detail) => {
      const messages: Record<typeof task, string> = {
        scope: t("scopeEntryChanged"),
        classification: t("classificationChanged"),
        description: t("descriptionSaved"),
        review: t("reviewDateChanged"),
      };
      onSaved(detail, messages[task]);
    });
  }

  const { showMissing, missingStatus } = useMissingInput(problem ? [task, problem] : null);

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      title={titles[task]}
      isOpen
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("save")}
      isSubmitting={write.busy}
      isDirty={dirty}
      onMissing={showMissing} disabledReason={dirty ? undefined : t("makeAChangeToSave")}
      error={write.error || undefined}
    >
      {savedChanges.length > 0 && <SavedChangesNotice changes={savedChanges} />}
      {task === "scope" && (
        <ScopeEntryField access={access} value={scopeEntryId} onChange={(next) => edit({ scopeEntryId: next })} isDisabled={write.busy}
          onAccessChange={onAccessChange} />
      )}
      {task === "classification" && <ClassificationField value={tags} onChange={(next) => edit({ tags: next })} isDisabled={write.busy} />}
      {task === "description" && (
        <TextArea label={t("description")} status={missingStatus("description")} isOptional rows={4} value={description} onChange={(next) => edit({ description: next })} isDisabled={write.busy} />
      )}
      {task === "review" && (
        <DateField label={t("nextReview")} status={missingStatus("review")} value={toDateValue(reviewDueOn ?? "")}
          onChange={(value) => edit({ reviewDueOn: value ?? null })} isDisabled={write.busy} isRequired />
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
  const { t } = useTranslation("incidents-actions-registers");
  const write = useAssetWrite(onAccessChange, { kind: "retire", onStale });
  return (
    <ConfirmDialog
      cancelLabel={t("cancel")}
      isOpen
      onClose={onClose}
      title={t("retire", { name: asset.name })}
      description={isManual(asset)
        ? t("theProgramStopsCoveringThisSystemIts")
        : t("theProgramStopsCoveringItAndListing", { value: sourceLabel(asset) })}
      actionLabel={t("retireAction")}
      actionVariant="destructive"
      isBusy={write.busy}
      error={write.error || undefined}
      onConfirm={() => void write.run(
        (_requestId, signal) => retireAsset(access, asset, signal),
        (detail) => onSaved(detail, t("retired", { name: detail.asset.name })),
      )}
    />
  );
}

/**
 * One asset's record page (`/connectors/assets/<id>`): DESIGN.md pattern 1, record page. Its facts with the owner
 * changed in place, the other decisions in the header's "..." menu, each in a one-field dialog, and the history,
 * the linked risks and the provider's details as tabs.
 */
function AssetRecordPage({ access, assetId, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  assetId: string;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const { t: risksText } = useTranslation("policies-risks-checks");
  const canReadRisks = reachesSection(access, "riskAssets");
  const requested = parseAssetRecordRoute(search);
  const route: AssetRecordRoute = requested.tab === "risks" && !canReadRisks ? { ...requested, tab: "history" } : requested;
  const detail = useAssetDetail(access, assetId, onAccessChange);
  const sync = useAssetCacheSync(access);
  const toast = useActionToast();
  const heading = useRef<HTMLHeadingElement>(null);
  const { tabId, panelId } = useTabPanelIds<AssetTab>();
  const [task, setTask] = useState<Task | null>(null);
  const asset = detail.data?.asset;
  useRecordTitle(asset?.name);
  const loadedId = asset?.id;
  useEffect(() => { if (loadedId) heading.current?.focus(); }, [loadedId]);

  const backHref = assetsBackHref(route.from);
  const crumbs = (
    <Breadcrumbs label={t("assetNavigation")}>
      <BreadcrumbItem href={backHref}>{t("assets")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{asset?.name ?? t("asset")}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.notFound) {
    return (
      <Page type="record" title={t("asset")} breadcrumbs={crumbs}>
        <RecordNotFound title={t("assetNotFound")} back={{ href: backHref, label: t("backToAssets") }} />
      </Page>
    );
  }
  if (!asset) {
    if (detail.isError) {
      return (
        <Page type="record" title={t("asset")} breadcrumbs={crumbs}>
          <PageFailure kind="load" title={t("theAssetCouldNotBeLoaded")} onRetry={detail.retry} />
        </Page>
      );
    }
    return (
      <PageSkeleton kind="record" label={t("loadingAsset")} breadcrumbs={crumbs} hasOutcome hasTabs />
    );
  }

  const retired = asset.state === "retired";
  const manual = isManual(asset);
  const leftOut = detail.data?.tests?.leftOut;
  const saved = (next: AssetDetail, message?: string) => {
    sync(next);
    setTask(null);
    if (message) toast.done(message);
  };

  const menu: MoreMenuProps["items"] = retired ? [] : [
    // A repository's scope is the decision on the GitHub screen, so it is not changed here.
    ...(scopedOnGitHub(asset) ? [] : [{ label: t("changeScopeEntry"), onClick: () => setTask("scope") }]),
    { label: t("changeClassification"), onClick: () => setTask("classification") },
    ...(manual
      ? [
        { label: t("editDescription"), onClick: () => setTask("description") },
        { label: t("changeReviewDate"), onClick: () => setTask("review") },
      ]
      : []),
    ...(detail.data && canLeaveOut(access, detail.data) ? [{ label: t("assetTests.leaveOut"), onClick: () => setTask("leaveOut") }] : []),
    ...(detail.data && canTestAgain(access, detail.data) ? [{ label: t("assetTests.testAgain"), onClick: () => setTask("testAgain") }] : []),
    { type: "divider" as const },
    { label: t("retireAction"), variant: "destructive" as const, onClick: () => setTask("retire") },
  ];

  // The panel on the history tab dates the last listing or the next review; a retired asset has no review step.
  const hasPanelDate = route.tab === "history" && !(manual && retired);
  const facts = (
    <Facts
      placement="page"
      aria-label={t("assetSummary")}
      items={[
        { label: t("kind"), value: assetKindText(asset) },
        {
          label: t("owner"),
          value: (
            <OwnerField
              access={access}
              owner={asset.owner ?? null}
              canChange={!retired}
              emptyLabel={translate("noOwner")}
              onSave={async (ownerMemberId) => {
                // OwnerField confirms the change itself.
                const signal = withRequestTimeout(new AbortController().signal);
                saved(await saveAssetChange(access, asset, { ownerMemberId }, signal).catch((failure: unknown) => {
                  // OwnerField offers a reload when a colleague named another owner meanwhile.
                  throw failure instanceof RecordChangedError ? new ApiError(409, "revision_changed") : failure;
                }));
              }}
              onReload={detail.retry}
              onAuthFailure={onAccessChange}
            />
          ),
        },
        {
          label: t("scopeEntry"),
          value: <ScopeFact asset={asset} access={access} />,
        },
        { label: t("classification"), value: <Classification tags={asset.classification} /> },
        ...(leftOut ? [{ label: t("assetTests.title"), value: <TestsFact leftOut={leftOut} /> }] : []),
        ...(hasPanelDate ? [] : [manual
          ? { label: t("nextReview"), value: asset.reviewDueOn ? <DateText value={asset.reviewDueOn} /> : <Text color="secondary">{t("noDate")}</Text> }
          : { label: t("lastListed"), value: <DateText value={asset.lastSeenAt} /> }]),
      ]}
    />
  );

  const tabs = (
    <TabList
      role="tablist"
      value={route.tab}
      onChange={(value) => onNavigateSearch(
        buildAssetRecordSearch(asset.id, { ...route, tab: value as AssetTab }),
        { replace: true },
      )}
      aria-label={t("assetSections")}
    >
      <Tab id={tabId("history")} panelId={panelId("history")} value="history" label={t("history")} />
      {canReadRisks && <Tab id={tabId("risks")} panelId={panelId("risks")} value="risks" label={risksText("riskAssets.risks")} />}
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label={t("details")} />
    </TabList>
  );

  const notice = detail.isError ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title={t("theAssetCouldNotBeRefreshed")}
      description={t("showingTheLastLoadedRecord")}
      onRetry={detail.retry}
    />
  ) : undefined;

  let overlay: ReactNode = null;
  if (task === "retire") {
    overlay = <RetireDialog asset={asset} access={access} onClose={() => setTask(null)} onSaved={saved} onStale={detail.retry} onAccessChange={onAccessChange} />;
  } else if (task === "leaveOut" || task === "testAgain") {
    overlay = (
      <AssetTestsDialog asset={asset} access={access} testsAgain={task === "testAgain"} onClose={() => setTask(null)} onSaved={saved}
        onStale={detail.retry} onAccessChange={onAccessChange} />
    );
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
      secondaryActions={menu.length > 0 ? <PageHeaderMenu label={t("moreActionsFor", { name: asset.name })} items={menu} /> : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(route.tab), labelledBy: tabId(route.tab) }}
      facts={facts}
      plainFacts
      leadFacts={[t("owner"), t("nextReview"), t("scopeEntry"), ...(leftOut ? [t("assetTests.title")] : [])]}
      notice={notice}
      isBusy={detail.isFetching}
      overlays={overlay}
    >
      {route.tab === "history" && (
        <>
          <AssetOutcome asset={asset} history={detail.data?.history ?? []} />
          <History asset={asset} history={detail.data?.history ?? []} />
        </>
      )}
      {route.tab === "risks" && (
        <RiskAssetLinks key={asset.id} access={access} of="asset" recordId={asset.id} isTitleHidden
          canChange={{ link: !retired, unlink: true }}
          onAccessError={(failure) => onAccessChange(failure instanceof ApiError ? failure : undefined)} />
      )}
      {route.tab === "details" && <Details access={access} asset={asset} history={detail.data?.history ?? []} />}
    </Page>
  );
}

export default AssetRecordPage;
