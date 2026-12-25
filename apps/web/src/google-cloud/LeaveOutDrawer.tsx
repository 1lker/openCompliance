import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { collectionRefusals } from "../connectors/CollectionNotice";
import { connectorCount, connectorText, searchText } from "../connectors/connectorText";
import { ControlScopeError } from "../controls/transport";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { useServerError } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";
import { Notice } from "../ui/layout";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { RecordPicker, SelectionTray, usePickerSelection, type PickerRecord } from "../ui/pickers/RecordPicker";
import { EXCLUSION_REASON_MAX, EXCLUSIONS_MAX } from "./constants";
import { isFolder, resourceId } from "./exclusions";
import { googleCloudResourcesQuery } from "./queries";
import { leaveOut, type GoogleCloudConnection } from "./transport";

/** Between the names of a folder path. */
const PATH_SEPARATOR = " / ";

/** Why Google or the connection refused, or `fallback`. */
function refusal(error: unknown, fallback: string): string {
  const code = apiErrorCode(error);
  switch (code) {
    case "credential_refused": return connectorText("providers.googleCloud.googleRefusedTheCredential");
    case "credential_unreadable": return connectorText("providers.googleCloud.noGoogleCredentialCouldBeReadOnThe");
    case "source_unavailable": return connectorText("providers.googleCloud.googleCouldNotBeReached");
    default: return (code && collectionRefusals.get(code)) ?? fallback;
  }
}

/** DESIGN.md patterns 2 and 9 (form drawer, record picker): what the runs stop reading, and why. */
export default function LeaveOutDrawer({ access, standing, onClose, onLeftOut, onAccessChange }: {
  access: WorkspaceAccess;
  /** How many projects and folders are left out already. */
  standing: number;
  onClose: () => void;
  onLeftOut: (connection: GoogleCloudConnection) => void;
  onAccessChange: () => void;
}) {
  const { t, i18n } = useTranslation("evidence-connectors");
  const listing = useQuery(googleCloudResourcesQuery(access));
  const { selectedIds, selectedSet, toggleOne, toggleMany, removeKey } = usePickerSelection();
  const [search, setSearch] = useState("");
  const [reason, setReason] = useState("");
  const [failure, setFailure] = useState("");
  const serverError = useServerError(failure, null);

  const resources = listing.data?.resources ?? [];
  const chosen = resources.filter((item) => selectedSet.has(item.resource) && !item.leftOut);
  const needle = searchText(search.trim(), i18n.language);
  const records: PickerRecord[] = resources
    .filter((item) => searchText([item.name, item.resource, item.path.join(PATH_SEPARATOR)].join("\n"), i18n.language).includes(needle))
    .map((item) => ({
      key: item.resource,
      title: item.name,
      kind: isFolder(item.resource) ? t("providers.googleCloud.leftOut.folder") : t("providers.common.project"),
      reference: resourceId(item.resource),
      result: <Text color="secondary">{item.path.join(PATH_SEPARATOR) || t("providers.common.organization")}</Text>,
      disabledReason: item.leftOut ? t("providers.googleCloud.leftOut.already") : undefined,
    }));

  const saving = useMutation({
    mutationFn: () => leaveOut(access, { resources: chosen.map((item) => item.resource), reason: reason.trim() }),
    onSuccess: onLeftOut,
    onError: (error) => {
      if (error instanceof ControlScopeError) {
        onAccessChange();
        return;
      }
      if (isAuthError(error)) return;
      if (apiErrorCode(error) === "not_found") {
        setFailure(t("providers.googleCloud.leftOut.unlisted"));
        void listing.refetch();
        return;
      }
      setFailure(refusal(error, t("providers.googleCloud.leftOut.failed")));
    },
  });

  const { showMissing, missingStatus } = useMissingInput(
    chosen.length === 0 ? ["resources", t("providers.googleCloud.leftOut.chooseOne")]
      : reason.trim() === "" ? ["reason", t("providers.googleCloud.leftOut.reasonMissing")]
        : codePointLength(reason.trim()) > EXCLUSION_REASON_MAX
          ? ["reason", t("providers.common.useUpToCharacters", { v0: connectorCount(EXCLUSION_REASON_MAX) })]
          : null,
  );

  return (
    <FormDrawer
      title={t("providers.googleCloud.leftOut.drawerTitle")}
      size="wide"
      onClose={onClose}
      onSubmit={() => {
        setFailure("");
        serverError.submitted();
        saving.mutate();
      }}
      submitLabel={t("providers.googleCloud.leftOut.action")}
      onMissing={showMissing}
      isSubmitting={saving.isPending}
      isDirty={selectedIds.length > 0 || reason.trim() !== ""}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
    >
      <FormSection title={t("providers.googleCloud.leftOut.resources")} description={t("providers.googleCloud.leftOut.folderHint")}>
        {listing.data?.complete === false && (
          <Notice status="warning" title={t("providers.googleCloud.leftOut.incomplete")} />
        )}
        <MissingNote status={missingStatus("resources")} />
        <RecordPicker
          label={t("providers.googleCloud.leftOut.resources")}
          columns={{ record: t("providers.googleCloud.leftOut.name"), result: t("providers.googleCloud.leftOut.inside"), date: null }}
          resultKind="prose"
          records={records}
          selectedKeys={selectedSet}
          count={standing + chosen.length}
          limit={EXCLUSIONS_MAX}
          onToggle={toggleOne}
          onToggleAll={toggleMany}
          search={search}
          onSearch={setSearch}
          liveSearch
          searchLabel={t("providers.googleCloud.leftOut.search")}
          searchDescription={t("providers.googleCloud.leftOut.searchHint")}
          loading={listing.isPending || (listing.isFetching && !listing.data)}
          error={listing.isError && !listing.isFetching ? refusal(listing.error, t("providers.googleCloud.leftOut.loadFailed")) : undefined}
          onRetry={() => void listing.refetch()}
          hasMore={false}
          loadingMore={false}
          onLoadMore={() => undefined}
          isDisabled={saving.isPending}
          emptyText={t("providers.googleCloud.leftOut.noneFound")}
          noMatchText={t("providers.googleCloud.leftOut.noMatch")}
        />
      </FormSection>
      <FormSection>
        <TextInput
          label={t("providers.common.reason")}
          labelTooltip={t("providers.googleCloud.leftOut.reasonHint")}
          status={missingStatus("reason")}
          value={reason}
          onChange={setReason}
          isDisabled={saving.isPending}
        />
      </FormSection>
      <FormDrawerFooterContent>
        <SelectionTray
          items={chosen.map((item) => ({ key: item.resource, label: item.name, onRemove: () => removeKey(item.resource) }))}
          count={chosen.length}
          isDisabled={saving.isPending}
        />
      </FormDrawerFooterContent>
    </FormDrawer>
  );
}
