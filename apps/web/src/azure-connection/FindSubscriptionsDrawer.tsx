import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { asSentence, connectorCount, connectorText, searchText } from "../connectors/connectorText";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { STALE_TIME } from "../shared/queryTiming";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";
import { Identifier } from "../ui/Identifier";
import { EmptyState, Notice, PageFailure, Rows, TightStack } from "../ui/layout";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { RecordPicker, SelectionTray, usePickerSelection, type PickerRecord } from "../ui/pickers/RecordPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { azureConnectionKeys } from "./queries";
import { addAzureSubscriptions, findAzureSubscriptions, type AzureFoundSubscription } from "./transport";

/** The server setting that names the subscriptions when the app may not change them. */
const SUBSCRIPTIONS_SETTING = "OPEN_COMPLIANCE_AZURE_SUBSCRIPTIONS";
const SET_BY_ENVIRONMENT = "connector_setting_set_by_environment";

/** What the server said went wrong, or undefined when it gave no reason a reader can act on. */
function reason(error: unknown): string | undefined {
  switch (apiErrorCode(error)) {
    case "credential_refused":
      return asSentence(connectorText("providers.azure.azureRefusedTheCredential"));
    case "credential_unreadable":
      return asSentence(connectorText("providers.azure.theCredentialCannotBeReadOnTheServer"));
    case "source_unavailable":
      return connectorText("providers.azure.azureCouldNotBeReachedTryAgain");
    case "source_rate_limited":
      return connectorText("providers.azure.find.rateLimited");
    case "connector_scope_changed":
      return connectorText("connectors.connectionChanged");
    case "connector_disconnected":
      return connectorText("providers.azure.azureIsDisconnected");
    default:
      return undefined;
  }
}

/** What can be added stands first, then what Azure has not enabled, then what is there already. */
function rank(subscription: AzureFoundSubscription): number {
  if (subscription.connected) return 2;
  return subscription.enabled ? 0 : 1;
}

/** DESIGN.md pattern 9 (record picker): the subscriptions the connected identity can read, of which an administrator picks. */
export default function FindSubscriptionsDrawer({ access, onClose, onAdded }: {
  access: WorkspaceAccess;
  onClose: () => void;
  /** The subscriptions are saved; the server loads the connector again before the connection lists them. */
  onAdded: (subscriptionIds: string[]) => void;
}) {
  const { t, i18n } = useTranslation("evidence-connectors");
  const toast = useActionToast();
  const [search, setSearch] = useState("");
  const [error, setError] = useState("");
  const [unreadable, setUnreadable] = useState<ReadonlySet<string>>(new Set());
  const [added, setAdded] = useState<ReadonlySet<string>>(new Set());
  const { selectedIds, selectedSet, toggleOne, toggleMany, removeKey, setSelectedIds } = usePickerSelection();

  const found = useQuery({
    queryKey: azureConnectionKeys.foundSubscriptions(access),
    queryFn: ({ signal }) => findAzureSubscriptions(access, withRequestTimeout(signal, VERIFICATION_TIMEOUT_MS)),
    // Each opening asks Azure once; only a save that keeps the drawer open asks it again.
    staleTime: STALE_TIME.never,
    gcTime: 0,
    retry: false,
  });

  const subscriptions = (found.data?.subscriptions ?? [])
    .map((item) => (added.has(item.subscriptionId) ? { ...item, connected: true } : item))
    .sort((left, right) => rank(left) - rank(right));
  const missing = subscriptions.filter((item) => !item.connected);
  const available = missing.filter((item) => item.enabled);
  const chosen = available.filter((item) => selectedSet.has(item.subscriptionId));
  const canAdd = found.data?.canAdd ?? true;
  const placesLeft = found.data?.placesLeft ?? 0;
  const isFull = placesLeft === 0;

  const adding = useMutation({
    mutationFn: (subscriptionIds: string[]) =>
      addAzureSubscriptions(access, subscriptionIds, withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS)),
    onSuccess: (results) => {
      const refused = results.filter((result) => result.outcome === "not_readable").map((result) => result.subscriptionId);
      const saved = results.filter((result) => result.outcome !== "not_readable").map((result) => result.subscriptionId);
      if (saved.length > 0) {
        toast.done(t("providers.azure.find.added", { count: saved.length, amount: connectorCount(saved.length) }));
        onAdded(saved);
      }
      if (refused.length === 0) {
        onClose();
        return;
      }
      const names = refused.map((id) => subscriptions.find((item) => item.subscriptionId === id)?.name ?? id);
      setAdded((current) => new Set([...current, ...saved]));
      setSelectedIds(refused);
      setUnreadable(new Set(refused));
      setError(t("providers.azure.find.notReadable", {
        names: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(names),
      }));
    },
    onError: async (failure) => {
      if (isAuthError(failure)) return;
      // The list then says that the server names the subscriptions, and how to add one there.
      if (apiErrorCode(failure) === SET_BY_ENVIRONMENT && (await found.refetch()).data?.canAdd === false) return;
      setError(reason(failure) ?? t("providers.azure.find.addFailed"));
    },
  });
  const busy = adding.isPending;

  const needle = searchText(search, i18n.language);
  const records: PickerRecord[] = subscriptions
    .filter((item) => searchText(`${item.name} ${item.subscriptionId}`, i18n.language).includes(needle))
    .map((item) => ({
      key: item.subscriptionId,
      title: item.name,
      kind: item.subscriptionId,
      disabledReason: item.connected ? t("providers.azure.find.alreadyAdded")
        : item.enabled ? undefined : t("providers.azure.find.notEnabled"),
    }));

  function changed() {
    setError("");
    setUnreadable(new Set());
  }

  const { showMissing, missingStatus } = useMissingInput(
    available.length > 0 && !isFull && chosen.length === 0 ? ["subscriptions", t("providers.azure.find.chooseOne")] : null);

  const offersPicker = canAdd && missing.length > 0;
  const canSubmit = found.isPending || offersPicker;

  const content = !found.data ? (
    found.isError ? (
      <PageFailure kind="load" title={t("providers.azure.find.loadFailed")}
        description={reason(found.error) ?? t("providers.common.tryAgain")}
        onRetry={() => void found.refetch()} isRetrying={found.isFetching} />
    ) : (
      <RegionSkeleton label={t("providers.azure.find.loading")} />
    )
  ) : missing.length === 0 ? (
    <EmptyState variant="first-use" hint={t("providers.azure.find.missingHint")}>
      {t("providers.azure.find.noneLeft")}
    </EmptyState>
  ) : !canAdd ? (
    <>
      <Notice status="info" title={t("providers.azure.find.setOnServer")} description={t("providers.azure.find.setOnServerHint")}>
        <Identifier value={SUBSCRIPTIONS_SETTING} label={t("providers.azure.find.settingName")} isWhole />
      </Notice>
      <FormSection title={t("providers.azure.find.notAddedYet")} count={missing.length} description={t("providers.azure.find.missingHint")}>
        <Rows aria-label={t("providers.azure.find.notAddedYet")}>
          {missing.map((item) => (
            <ListItem
              key={item.subscriptionId}
              label={<bdi>{item.name}</bdi>}
              description={(
                <TightStack>
                  <Identifier value={item.subscriptionId} label={t("providers.azure.find.subscriptionId")} isWhole />
                  {!item.enabled && <Text color="secondary">{t("providers.azure.find.notEnabled")}</Text>}
                </TightStack>
              )}
            />
          ))}
        </Rows>
      </FormSection>
    </>
  ) : (
    <FormSection title={t("providers.azure.subscriptions")} description={t("providers.azure.find.missingHint")}>
      <RecordPicker
        label={t("providers.azure.subscriptions")}
        columns={{ record: t("providers.azure.find.subscription"), result: null, date: null }}
        records={records}
        selectedKeys={selectedSet}
        count={chosen.length}
        limit={isFull ? undefined : placesLeft}
        onToggle={(record, checked) => { toggleOne(record, checked); changed(); }}
        onToggleAll={(rows, checked) => { toggleMany(rows, checked); changed(); }}
        search={search}
        onSearch={setSearch}
        liveSearch
        searchLabel={t("providers.azure.find.search")}
        loading={false}
        hasMore={false}
        loadingMore={false}
        onLoadMore={() => undefined}
        isDisabled={busy || isFull}
        emptyText={t("providers.azure.find.noneLeft")}
        noMatchText={t("providers.azure.find.noMatch")}
      />
      <MissingNote status={missingStatus("subscriptions")} />
      {!isFull && available.length > 0 && (
        <FormDrawerFooterContent>
          <SelectionTray
            items={chosen.map((item) => ({
              key: item.subscriptionId,
              label: item.name,
              isRefused: unreadable.has(item.subscriptionId),
              onRemove: () => { removeKey(item.subscriptionId); changed(); },
            }))}
            count={chosen.length}
            limit={placesLeft}
            isDisabled={busy}
          />
        </FormDrawerFooterContent>
      )}
    </FormSection>
  );

  return (
    <FormDrawer
      title={t("providers.azure.find.title")}
      size="wide"
      onClose={onClose}
      onSubmit={canSubmit ? () => {
        setError("");
        adding.mutate(selectedIds.filter((id) => available.some((item) => item.subscriptionId === id)));
      } : undefined}
      submitLabel={t("providers.azure.find.add")}
      cancelLabel={canSubmit ? undefined : t("evidence.close")}
      isSubmitting={busy}
      isSubmitDisabled={found.isPending}
      onMissing={showMissing}
      disabledReason={!found.data || !offersPicker ? undefined
        : isFull ? t("providers.azure.find.full")
          : available.length === 0 ? t("providers.azure.find.noneEnabled") : undefined}
      isDirty={chosen.length > 0}
      error={error || undefined}
    >
      {content}
    </FormDrawer>
  );
}
