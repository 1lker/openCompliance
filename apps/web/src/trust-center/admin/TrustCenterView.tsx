import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { publicTrustCenterHref } from "../../routes/paths";
import { DateText } from "../../ui/DateText";
import { useActionToast } from "../../ui/feedback";
import { PageHeaderActions, PageHeaderMenu } from "../../ui/PageHeader";
import { Panel } from "../../ui/Panel";
import { LifecycleText } from "../../ui/status/LifecycleText";
import { WorkspacePending } from "../../WorkspaceFeedback";
import type { NavigateSearchOptions } from "../../workspace-session/useWorkspaceNavigation";
import type { PublishDocumentInput, TrustCenterDocument, TrustCenterDocumentFilter } from "../types";
import PublishDocumentDrawer from "./PublishDocumentDrawer";
import PublishedDocumentPeek from "./PublishedDocumentPeek";
import PublishedDocumentsSection from "./PublishedDocumentsSection";
import { parseTrustCenterSearch, trustCenterSearch } from "./route";
import SubprocessorsSection from "./SubprocessorsSection";
import { isTrustCenterFailure, useTrustCenter } from "./useTrustCenter";

export const PUBLISH_DOCUMENT_BUTTON_ID = "publish-trust-center-document";
const STACKED_QUERY = "(width < 40rem)";

type ConfirmTask =
  | { kind: "withdraw"; document: TrustCenterDocument; error?: string }
  | { kind: "turn_off_subprocessors"; error?: string };

type FocusTarget = { kind: "publish" } | { kind: "menu"; id: string } | { kind: "heading" };

function focusElement(target: FocusTarget) {
  if (target.kind === "publish") return document.getElementById(PUBLISH_DOCUMENT_BUTTON_ID);
  if (target.kind === "menu") {
    const menu = document.querySelector<HTMLElement>(`button[data-trust-center-doc-actions="${CSS.escape(target.id)}"]`);
    if (menu) return menu;
  }
  const heading = document.querySelector<HTMLElement>("main h1");
  if (heading && !heading.hasAttribute("tabindex")) heading.tabIndex = -1;
  return heading;
}

/**
 * Operator Trust Center screen (IAN-15, IAN-311):
 * DESIGN.md patterns 1 (register + InfoDrawer peek), 2 (FormDrawer publish), 11 (destructive
 * Withdraw/Turn off in MoreMenu -> AlertDialog), and 18 (horizontal facts strip + ActionRegion).
 */
export default function TrustCenterView({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useTrustCenter(access, onAccessChange);
  const toast = useActionToast();
  const isStacked = useMediaQuery(STACKED_QUERY);
  const route = parseTrustCenterSearch(search);

  const [publishing, setPublishing] = useState(false);
  const [publishError, setPublishError] = useState("");
  const [task, setTask] = useState<ConfirmTask>();
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();

  useEffect(() => {
    if (!focusTarget || publishing || task) return;
    focusElement(focusTarget)?.focus();
    setFocusTarget(undefined);
  }, [focusTarget, publishing, task]);

  function openPublish() {
    toast.clearFailures();
    setPublishError("");
    setPublishing(true);
  }

  function openPeek(documentId: string) {
    onNavigateSearch(trustCenterSearch({ documentId, status: route.status }), { replace: false });
  }

  function closePeek() {
    onNavigateSearch(trustCenterSearch({ documentId: null, status: route.status }), { replace: false });
  }

  function setStatusFilter(status: TrustCenterDocumentFilter) {
    onNavigateSearch(trustCenterSearch({ documentId: route.documentId, status }), { replace: true });
  }

  async function handlePublish(input: PublishDocumentInput) {
    setPublishError("");
    const result = await vm.publish(input);
    if (isTrustCenterFailure(result)) {
      if (result.message) setPublishError(result.message);
      return;
    }
    setPublishing(false);
    toast.done("Document published");
    openPeek(result.id);
  }

  async function handleWithdraw(doc: TrustCenterDocument) {
    const result = await vm.withdraw(doc.id);
    if (isTrustCenterFailure(result)) {
      if (result.changed) {
        setTask(undefined);
        setFocusTarget({ kind: "heading" });
        if (result.message) toast.failed(result.message);
      } else if (result.message) {
        setTask({ kind: "withdraw", document: doc, error: result.message });
      }
      return;
    }
    setTask(undefined);
    toast.done("Document withdrawn");
    setFocusTarget({ kind: "heading" });
  }

  async function handleTurnOnSubprocessors() {
    const result = await vm.updateSettings({ subprocessorsEnabled: true });
    if (isTrustCenterFailure(result)) {
      if (result.message) {
        toast.failed(result.message, { retry: () => void handleTurnOnSubprocessors() });
      }
      return;
    }
    toast.clearFailures();
    toast.done("Subprocessor list turned on");
  }

  async function handleTurnOffSubprocessors() {
    const result = await vm.updateSettings({ subprocessorsEnabled: false });
    if (isTrustCenterFailure(result)) {
      if (result.message) setTask({ kind: "turn_off_subprocessors", error: result.message });
      return;
    }
    setTask(undefined);
    toast.done("Subprocessor list turned off");
    setFocusTarget({ kind: "heading" });
  }

  if (vm.status === "unavailable") {
    return (
      <Banner
        status="warning"
        role="alert"
        title={<Heading level={2}>Trust Center unavailable</Heading>}
        description="Could not confirm that you have program management access here. An administrator of this workspace can update your presets."
        endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
      />
    );
  }

  if (!vm.overview && vm.status === "loading") {
    return <WorkspacePending view="trust-center" />;
  }

  if (!vm.overview) {
    return (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load Trust Center</Heading>}
        description="The Trust Center settings and published documents could not be retrieved. Try again."
        endContent={<Button label="Retry" onClick={vm.retry} />}
      />
    );
  }

  const { overview } = vm;
  const publicUrl = publicTrustCenterHref(overview.settings.slug);
  const openedDocument = route.documentId
    ? overview.documents.find((doc) => doc.id === route.documentId)
    : undefined;
  const peekNotFound = route.documentId !== null && openedDocument === undefined;

  const factsItems = (
    <>
      <MetadataListItem label="Public page">
        <Link href={publicUrl} hasUnderline>{publicUrl}</Link>
      </MetadataListItem>
      <MetadataListItem label="Published documents">
        <Text hasTabularNumbers>{overview.publishedCount}</Text>
      </MetadataListItem>
      <MetadataListItem label="Subprocessor list">
        <LifecycleText kind="test" state={overview.settings.subprocessorsEnabled ? "enabled" : "disabled"} />
      </MetadataListItem>
      <MetadataListItem label="Active subprocessors">
        <Text hasTabularNumbers>{overview.subprocessors.length}</Text>
      </MetadataListItem>
    </>
  );

  return (
    <VStack gap={5}>
      <PageHeaderActions>
        {overview.documentStorageAvailable && (
          <Button
            id={PUBLISH_DOCUMENT_BUTTON_ID}
            label="Publish document"
            variant="primary"
            onClick={openPublish}
          />
        )}
        <PageHeaderMenu
          label="More Trust Center actions"
          items={[{ label: "Open public page", href: publicUrl }]}
        />
      </PageHeaderActions>

      {vm.status === "error" && (
        <Banner
          status="warning"
          role="status"
          title={<Heading level={2}>Trust Center could not be refreshed</Heading>}
          description={vm.loadedAt
            ? <>Showing results loaded at <DateText value={vm.loadedAt} withTime />.</>
            : "Showing the last loaded Trust Center state."}
          endContent={<Button label="Retry" variant="secondary" onClick={vm.retry} />}
        />
      )}

      <Panel>
        {isStacked
          ? <MetadataList label={{ position: "top" }}>{factsItems}</MetadataList>
          : <MetadataList orientation="horizontal">{factsItems}</MetadataList>}
      </Panel>

      <PublishedDocumentsSection
        access={access}
        documentStorageAvailable={overview.documentStorageAvailable}
        documents={overview.documents}
        publishedCount={overview.publishedCount}
        withdrawnCount={overview.withdrawnCount}
        filter={route.status}
        openedId={route.documentId}
        onFilterChange={setStatusFilter}
        onOpenPeek={openPeek}
        onRequestWithdraw={(doc) => {
          toast.clearFailures();
          setTask({ kind: "withdraw", document: doc });
        }}
      />

      <SubprocessorsSection
        enabled={overview.settings.subprocessorsEnabled}
        subprocessors={overview.subprocessors}
        busy={vm.isUpdatingSettings}
        onTurnOn={() => void handleTurnOnSubprocessors()}
        onRequestTurnOff={() => {
          toast.clearFailures();
          setTask({ kind: "turn_off_subprocessors" });
        }}
      />

      <PublishDocumentDrawer
        access={access}
        isOpen={publishing}
        busy={vm.isPublishing}
        error={publishError}
        onClose={() => {
          setPublishing(false);
          setPublishError("");
          setFocusTarget({ kind: "publish" });
        }}
        onSubmit={(input) => void handlePublish(input)}
      />

      {!publishing && (
        <PublishedDocumentPeek
          slug={overview.settings.slug}
          document={openedDocument}
          notFound={peekNotFound}
          isBusy={vm.isWithdrawing}
          onClose={closePeek}
          onRequestWithdraw={(doc) => {
            toast.clearFailures();
            setTask({ kind: "withdraw", document: doc });
          }}
        />
      )}

      {task?.kind === "withdraw" && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => {
            if (!open && !vm.isWithdrawing) {
              setTask(undefined);
              setFocusTarget({ kind: "menu", id: task.document.id });
            }
          }}
          title={`Withdraw ${task.document.publicTitle}?`}
          description={[
            task.error,
            "Anonymous visitors lose access to this document immediately. The evidence document stays in Evidence.",
          ].filter(Boolean).join(" ")}
          actionLabel={task.error ? "Retry" : "Withdraw document"}
          cancelLabel="Cancel"
          isActionLoading={vm.isWithdrawing}
          onAction={() => void handleWithdraw(task.document)}
        />
      )}

      {task?.kind === "turn_off_subprocessors" && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => {
            if (!open && !vm.isUpdatingSettings) setTask(undefined);
          }}
          title="Turn off public subprocessor list?"
          description={[
            task.error,
            "Anonymous visitors will no longer see the subprocessor list on the public Trust Center. Your vendor register is unchanged.",
          ].filter(Boolean).join(" ")}
          actionLabel={task.error ? "Retry" : "Turn off"}
          cancelLabel="Cancel"
          isActionLoading={vm.isUpdatingSettings}
          onAction={() => void handleTurnOffSubprocessors()}
        />
      )}
    </VStack>
  );
}
