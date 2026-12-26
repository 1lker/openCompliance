import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import type { SearchableItem } from "@astryxdesign/core/Typeahead";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { assetKeys } from "../assets/queries";
import { assetHref } from "../assets/route";
import { assetKindText, isCloudSystem, listAssets, type Asset } from "../assets/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { personInSentence } from "../program-scope/ScopeRecords";
import type { ScopePage } from "../program-scope/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { LINKED_ITEMS_MAX, REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { EmptyState, InlineFact, InlineFacts, ListRow, PageFailure, RecordPages, Region, Rows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { describedItem, SearchPicker, type SearchAnswer } from "../ui/pickers/SearchPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { riskRegisterKeys } from "./queries";
import {
  linkAssetRisks, linkRiskAssets, listAssetRisks, listRiskAssets, unlinkRiskAsset, type AssetRisk, type RiskAsset,
} from "./riskAssetTransport";
import { riskRecordHref } from "./route";
import { listRisks } from "./transport";

/** One linked record as its row shows it, whichever side the page stands on. */
type LinkedRecord = {
  id: string;
  recordId: string;
  name: string;
  href: string;
  /** What kind of asset it is; a risk has no kind. */
  kind?: string;
  /** A state worth saying: an asset that is not active, or a closed risk. */
  status?: ReactNode;
  /** A closed risk keeps its links. */
  isFixed: boolean;
  linkedAt: string;
  linkedBy: RiskAsset["linkedBy"];
};

function assetRecord(link: RiskAsset): LinkedRecord {
  const { id, assetId, name, state, linkedAt, linkedBy } = link;
  return {
    id, recordId: assetId, name, linkedAt, linkedBy, kind: assetKindText(link), href: assetHref(assetId, null), isFixed: false,
    status: state === "active" ? undefined : <RegisterLifecycle kind="asset" state={state} />,
  };
}

function riskRecord({ id, riskId, title, closed, linkedAt, linkedBy }: AssetRisk): LinkedRecord {
  return {
    id, recordId: riskId, name: title, linkedAt, linkedBy, href: riskRecordHref(riskId), isFixed: closed,
    status: closed ? <LifecycleText kind="remediation" state="closed" /> : undefined,
  };
}

function records<T>({ items, nextBefore }: ScopePage<T>, toRecord: (link: T) => LinkedRecord): ScopePage<LinkedRecord> {
  return { items: items.map(toRecord), nextBefore };
}

/** What tells two assets of like names apart: the kind, and for a cloud system also its region and account. */
function assetLine(asset: Asset): string {
  const { region, account, accountName }: Record<string, unknown> = isCloudSystem(asset) ? asset.details : {};
  return [assetKindText(asset), region, accountName ?? account]
    .filter((part) => typeof part === "string" && part.trim() !== "").join(" · ");
}

async function searchAssets(access: WorkspaceAccess, q: string, signal: AbortSignal): Promise<SearchAnswer<SearchableItem>> {
  const page = await listAssets(access, {
    q, source: null, kind: null, type: null, account: null, region: null, state: "active", attention: null, page: 1,
  }, signal);
  return { items: page.assets.map((asset) => describedItem(asset.id, asset.name, assetLine(asset))), hasMore: page.matching > page.assets.length };
}

async function searchRisks(access: WorkspaceAccess, q: string, signal: AbortSignal): Promise<SearchAnswer<SearchableItem>> {
  const page = await listRisks(access, null, signal, { q, status: "open" });
  return { items: page.items.map(({ id, title }) => ({ id, label: title })), hasMore: page.nextBefore !== null };
}

/** What differs between the assets of a risk and the risks of an asset. */
const sides = {
  risk: {
    title: "riskAssets.assets", empty: "riskAssets.noAssets", add: "riskAssets.linkAssets", loading: "riskAssets.loadingAssets",
    failed: "riskAssets.assetsFailed", moreFailed: "riskAssets.moreAssetsFailed", pages: "riskAssets.assetPages",
    linked: "riskAssets.assetsLinked", choose: "riskAssets.chooseAsset", linkFailed: "riskAssets.linkAssetsFailed",
    search: searchAssets, link: linkRiskAssets,
  },
  asset: {
    title: "riskAssets.risks", empty: "riskAssets.noRisks", add: "riskAssets.linkRisks", loading: "riskAssets.loadingRisks",
    failed: "riskAssets.risksFailed", moreFailed: "riskAssets.moreRisksFailed", pages: "riskAssets.riskPages",
    linked: "riskAssets.risksLinked", choose: "riskAssets.chooseRisk", linkFailed: "riskAssets.linkRisksFailed",
    search: searchRisks, link: linkAssetRisks,
  },
} as const;

/**
 * The links between a risk and the assets it is about, on either record: on a risk (`of="risk"`) its assets, on an asset
 * its risks. Only a member who manages the program sees it, so its caller asks `reachesSection(access, "riskAssets")`.
 */
export default function RiskAssetLinks({ access, of, recordId, canChange, isTitleHidden, onAccessError }: {
  access: WorkspaceAccess;
  of: "risk" | "asset";
  recordId: string;
  /** On a tab of the same name. */
  isTitleHidden?: boolean;
  /** Neither on a closed risk; a retired asset takes no new link but can lose one. */
  canChange: { link: boolean; unlink: boolean };
  onAccessError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const words = sides[of];
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [adding, setAdding] = useState(false);
  const [unlinking, setUnlinking] = useState<LinkedRecord | null>(null);

  const read = useCallback(async (before: string | null, signal: AbortSignal) => (of === "risk"
    ? records(await listRiskAssets(access, recordId, before, signal), assetRecord)
    : records(await listAssetRisks(access, recordId, before, signal), riskRecord)), [access, of, recordId]);
  const queryKey = of === "risk" ? riskRegisterKeys.assets(access, recordId) : assetKeys.risks(access, recordId);
  const onScopeError = useCallback((failure: unknown) => {
    if (!isAuthError(failure)) onAccessError(failure);
  }, [onAccessError]);
  const links = usePagedRecordsQuery(queryKey, read, onScopeError, { numbered: true });
  const items = links.page?.items ?? [];
  const isPaged = links.pageNumber > 1 || links.hasNext;

  /** Both records' lists and histories tell of the change. */
  function refresh(changed: readonly string[]) {
    const pairs = changed.map((other) => (of === "risk" ? { risk: recordId, asset: other } : { risk: other, asset: recordId }));
    for (const { risk, asset } of pairs) {
      for (const key of [riskRegisterKeys.assets(access, risk), riskRegisterKeys.revisions(access, risk), assetKeys.risks(access, asset), assetKeys.detail(access, asset)]) {
        void queryClient.invalidateQueries({ queryKey: key, exact: true });
      }
    }
  }

  const unlink = useMutation({
    mutationFn: (link: LinkedRecord) => {
      const [risk, asset] = of === "risk" ? [recordId, link.recordId] : [link.recordId, recordId];
      return unlinkRiskAsset(access, risk, asset, withRequestTimeout(new AbortController().signal));
    },
    onSuccess: (_done, link) => {
      refresh([link.recordId]);
      setUnlinking(null);
      toast.done(t("riskAssets.unlinked"));
    },
  });

  return (
    <Region
      title={t(words.title)}
      isTitleHidden={isTitleHidden}
      meta={items.length === 0 || isTitleHidden ? undefined
        : isPaged ? t("risks.countOnPage", { value: formatInlineCount(items.length) }) : formatInlineCount(items.length)}
      actions={canChange.link && links.page
        ? <Button label={t(words.add)} variant="secondary" onClick={() => setAdding(true)} />
        : undefined}
    >
      {items.length > 0 && (
        <Rows aria-label={t(words.title)}>
          {items.map((link) => (
            <ListRow
              key={link.id}
              wrapMeta
              title={link.name}
              href={link.href}
              status={link.status}
              meta={(
                <InlineFacts>
                  {link.kind && <InlineFact>{link.kind}</InlineFact>}
                  <InlineFact>
                    {t("risks.linkedBy", { person: personInSentence(link.linkedBy) })}{" "}
                    <DateText value={link.linkedAt} />
                  </InlineFact>
                </InlineFacts>
              )}
              keepsMenuSlot={canChange.unlink}
              menu={canChange.unlink && !link.isFixed ? (
                <MoreMenu
                  label={t("risks.moreItemActions", { title: link.name })}
                  items={[{
                    label: t("risks.unlink"),
                    variant: "destructive",
                    onClick: () => { unlink.reset(); setUnlinking(link); },
                  }]}
                />
              ) : undefined}
            />
          ))}
        </Rows>
      )}
      {links.page && items.length === 0 && (
        <EmptyState variant="first-use" placement="region">{t(words.empty)}</EmptyState>
      )}
      {links.status === "loading" && <RegionSkeleton label={t(words.loading)} rows={2} />}
      {links.status === "error" && (
        <PageFailure kind={links.page ? "refresh" : "load"} title={t(words.failed)} onRetry={() => links.load()} isRetrying={links.busy} />
      )}
      <RecordPages label={t(words.pages)} page={links.pageNumber} hasMore={links.hasNext} pageSize={REGISTER_PAGE_SIZE}
        itemCount={items.length} isDisabled={links.busy} onChange={links.goTo}
        failure={links.pageFailed ? { title: t(words.moreFailed), onRetry: links.retryPage, isRetrying: links.busy } : undefined} />
      <OverlayPresence value={adding}>
        <LinkDrawer
          access={access}
          of={of}
          recordId={recordId}
          linked={items}
          onAccessError={onAccessError}
          onClose={() => setAdding(false)}
          onLinked={(ids, changed) => {
            refresh(ids);
            setAdding(false);
            toast.done(changed === ids.length ? t(words.linked) : t("riskAssets.linkedSome", {
              changed: formatInlineCount(changed), chosen: formatInlineCount(ids.length),
            }));
          }}
        />
      </OverlayPresence>
      <OverlayPresence value={unlinking}>
        {(link) => (
          <ConfirmDialog
            isOpen
            onClose={() => { if (!unlink.isPending) setUnlinking(null); }}
            title={t("risks.unlinkQuestion", { title: link.name })}
            description={t("risks.unlinkEffect")}
            error={unlink.isError ? t(isClosedRisk(unlink.error) ? "riskAssets.closed" : "riskAssets.unlinkFailed") : undefined}
            actionLabel={t("risks.unlink")}
            cancelLabel={t("risks.cancel")}
            isBusy={unlink.isPending}
            onConfirm={() => unlink.mutate(link)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}

function isClosedRisk(failure: unknown): boolean {
  return failure instanceof ApiError && failure.code === "risk_closed";
}

function LinkDrawer({ access, of, recordId, linked, onAccessError, onClose, onLinked }: {
  access: WorkspaceAccess;
  of: "risk" | "asset";
  recordId: string;
  linked: readonly LinkedRecord[];
  onAccessError: (failure: unknown) => void;
  onClose: () => void;
  /** Called when at least one link is new. */
  onLinked: (ids: string[], changed: number) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const { t: g } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  const words = sides[of];
  const [chosen, setChosen] = useState<SearchableItem[]>([]);
  const save = useMutation({
    mutationFn: (ids: string[]) => words.link(access, recordId, ids, withRequestTimeout(new AbortController().signal)),
    onSuccess: (changed, ids) => { if (changed > 0) onLinked(ids, changed); },
  });
  const problem = chosen.length === 0 ? t(words.choose)
    : chosen.length > LINKED_ITEMS_MAX ? t("governance.limit", { ns: "translation" }) : null;
  const { showMissing, missingStatus } = useMissingInput(problem ? ["records", problem] : null);
  const failure = save.error instanceof ApiError ? save.error.code : undefined;
  const error = failure === "risk_closed" ? t("riskAssets.closed")
    : failure === "invalid_state_transition" ? t("riskAssets.retired") : t(words.linkFailed);

  return (
    <FormDrawer
      title={t(words.add)}
      submitLabel={t(words.add)}
      isSubmitting={save.isPending}
      onMissing={showMissing}
      isDirty={chosen.length > 0}
      error={save.isError ? error : save.data === 0 ? t("riskAssets.already") : undefined}
      onSubmit={() => { if (!problem) save.mutate(chosen.map(({ id }) => id)); }}
      onClose={onClose}
    >
      <SearchPicker<SearchableItem>
        isMultiple
        access={access}
        label={t(words.title)}
        isRequired
        isDisabled={save.isPending}
        status={missingStatus("records")}
        value={chosen}
        onChange={(items) => { save.reset(); setChosen(items); }}
        search={words.search}
        toItem={(item) => item}
        unavailableReason={(id) => (linked.some((link) => link.recordId === id) ? t("riskAssets.already") : undefined)}
        onAccessError={onAccessError}
        words={{
          placeholder: g("pick"), emptyList: g("pickEmpty"), noMatch: g("pickNone"),
          moreMatch: g("pickMore"), loadFailed: g("pickFailure"),
        }}
      />
    </FormDrawer>
  );
}
