import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { inlineCount } from "../i18n/people";
import { apiErrorCode, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { RecordPicker, SelectionTray, usePickerSelection, type PickerRecord } from "../ui/pickers/RecordPicker";
import { LifecycleText } from "../ui/status/LifecycleText";
import { LEAVER_VENDORS_MAX } from "./constants";
import { addLeaverVendors, type OffboardingRecord } from "./offboardingTransport";
import { leaverVendorsQuery, peopleKeys, rememberLeaver } from "./queries";

/**
 * DESIGN.md patterns 2 and 9 (form drawer, record picker): the recorded vendors that are not on a leaver's list. Each
 * chosen one becomes a system to confirm for this person alone. None starts selected: only a person knows who had an
 * account where.
 */
export default function AddVendorsDrawer({ access, record, onClose, onFailure }: {
  access: WorkspaceAccess;
  record: OffboardingRecord;
  onClose: () => void;
  /** The words of a refusal, or undefined when the form closes with it. */
  onFailure: (failure: unknown, fallback: string) => string | undefined;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const listing = useQuery(leaverVendorsQuery(access, record.id));
  const { selectedSet, toggleOne, toggleMany, removeKey } = usePickerSelection();
  const [search, setSearch] = useState("");
  const [error, setError] = useState("");

  const vendors = listing.data ?? [];
  const chosen = vendors.filter((vendor) => selectedSet.has(vendor.id));
  const listed = record.items.filter((item) => item.vendorId !== null).length;
  const needle = search.trim().toLocaleLowerCase();
  const records: PickerRecord[] = vendors
    .filter((vendor) => vendor.name.toLocaleLowerCase().includes(needle))
    .map((vendor) => ({
      key: vendor.id,
      title: vendor.name,
      kind: "",
      result: <LifecycleText kind="vendor" state={vendor.status} />,
    }));

  const add = useMutation({
    mutationFn: () => addLeaverVendors(access, record.id, chosen.map((vendor) => vendor.id), withRequestTimeout()),
    onSuccess: (saved) => {
      rememberLeaver(queryClient, access, saved);
      void queryClient.invalidateQueries({ queryKey: peopleKeys.leaverVendors(access, record.id) });
      toast.done(t("leaverVendors.added", { count: chosen.length, value: inlineCount(chosen.length) }));
      onClose();
    },
    onError: (failure) => {
      if (apiErrorCode(failure) === "offboarding_system_limit") {
        setError(t("leaverVendors.limit", { value: inlineCount(LEAVER_VENDORS_MAX) }));
        return;
      }
      if (isNotFoundError(failure)) {
        setError(t("leaverVendors.changed"));
        void listing.refetch();
        return;
      }
      setError(onFailure(failure, t("leaverVendors.addFailed")) ?? "");
    },
  });
  const { showMissing, missingStatus } = useMissingInput(
    chosen.length === 0 ? ["vendors", t("leaverVendors.chooseOne")] : null, record.id);

  return (
    <FormDrawer
      title={t("leaverVendors.add")}
      subtitle={record.person.displayName}
      size="wide"
      onClose={onClose}
      onSubmit={() => { setError(""); add.mutate(); }}
      submitLabel={chosen.length > 0
        ? t("leaverVendors.addCount", { count: chosen.length, value: inlineCount(chosen.length) })
        : t("leaverVendors.add")}
      isSubmitting={add.isPending}
      isDirty={chosen.length > 0}
      onMissing={showMissing}
      error={error || undefined}
    >
      <MissingNote status={missingStatus("vendors")} />
      <RecordPicker
        label={t("leaverVendors.vendors")}
        columns={{ record: t("leaverVendors.vendor"), result: t("leaverVendors.status"), date: null }}
        records={records}
        selectedKeys={selectedSet}
        count={listed + chosen.length}
        limit={LEAVER_VENDORS_MAX}
        onToggle={toggleOne}
        onToggleAll={toggleMany}
        search={search}
        onSearch={setSearch}
        liveSearch
        searchLabel={t("leaverVendors.search")}
        loading={listing.isPending || (listing.isFetching && !listing.data)}
        error={listing.isError && !listing.isFetching ? t("leaverVendors.readFailed") : undefined}
        onRetry={() => void listing.refetch()}
        hasMore={false}
        loadingMore={false}
        onLoadMore={() => undefined}
        isDisabled={add.isPending}
        emptyText={t("leaverVendors.none")}
        noMatchText={t("leaverVendors.noMatch")}
      />
      <FormDrawerFooterContent>
        <SelectionTray
          items={chosen.map((vendor) => ({ key: vendor.id, label: vendor.name, onRemove: () => removeKey(vendor.id) }))}
          count={chosen.length}
          isDisabled={add.isPending}
        />
      </FormDrawerFooterContent>
    </FormDrawer>
  );
}
