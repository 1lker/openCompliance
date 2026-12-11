import { Button } from "@astryxdesign/core/Button";
import { useClipboard } from "@astryxdesign/core/hooks";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { publicTrustCenterHref } from "../../routes/paths";
import { useActionToast } from "../../ui/feedback";
import { Facts, Page, PageFailure, ProseMeasure } from "../../ui/layout";
import { useRecentlySavedRow } from "../../ui/motion/useRecentlySavedRow";
import { ConfirmDialog } from "../../ui/overlay/Dialogs";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { PageHeaderMenu } from "../../ui/PageHeader";
import { Region } from "../../ui/Region";
import { PageSkeleton } from "../../ui/states/PageSkeleton";
import { LifecycleText } from "../../ui/status/LifecycleText";
import { WrittenText } from "../../ui/WrittenText";
import type { NavigateSearchOptions } from "../../workspace-session/useWorkspaceNavigation";
import type { PublishDocumentInput, TrustCenterDocument, TrustCenterDocumentFilter } from "../types";
import EditTrustCenterSettingsDialog, {
  type EditTrustCenterSettingsInput,
} from "./EditTrustCenterSettingsDialog";
import PublishDocumentDrawer from "./PublishDocumentDrawer";
import PublishedDocumentPeek, { TRUST_CENTER_PEEK_ID } from "./PublishedDocumentPeek";
import PublishedDocumentsSection from "./PublishedDocumentsSection";
import { parseTrustCenterSearch, trustCenterSearch } from "./route";
import SubprocessorsSection from "./SubprocessorsSection";
import { isTrustCenterFailure, useTrustCenter } from "./useTrustCenter";

export const PUBLISH_DOCUMENT_BUTTON_ID = "publish-trust-center-document";

type WithdrawSource = "table" | "peek";

type ConfirmTask =
  | { kind: "withdraw"; document: TrustCenterDocument; source: WithdrawSource; error?: string }
  | { kind: "turn_off_subprocessors"; error?: string };

type FocusTarget =
  | { kind: "publish" }
  | { kind: "header-menu" }
  | { kind: "menu"; id: string }
  | { kind: "peek-menu"; id: string }
  | { kind: "peek-heading" }
  | { kind: "heading" };

function isDialogOpen(dialog: HTMLElement): boolean {
  if (dialog instanceof HTMLDialogElement) {
    if (dialog.open) return true;
    try {
      return dialog.matches(":popover-open");
    } catch {
      return false;
    }
  }
  return true;
}

function openPeekDialog(): HTMLElement | null {
  const dialog = document
    .getElementById(TRUST_CENTER_PEEK_ID)
    ?.closest<HTMLElement>('dialog, [role="dialog"]');
  return dialog && isDialogOpen(dialog) ? dialog : null;
}

function peekHeadingOrClose(dialog: HTMLElement): HTMLElement | null {
  const heading = dialog.querySelector<HTMLElement>("h2");
  if (heading) {
    if (!heading.hasAttribute("tabindex")) heading.tabIndex = -1;
    return heading;
  }
  return dialog.querySelector<HTMLElement>('button[aria-label="Close"]');
}

function focusElement(target: FocusTarget): HTMLElement | null {
  if (target.kind === "publish") return document.getElementById(PUBLISH_DOCUMENT_BUTTON_ID);
  if (target.kind === "header-menu") {
    const headerMenu = document.querySelector<HTMLElement>("button[data-trust-center-header-actions]");
    if (headerMenu) return headerMenu;
  }
  if (target.kind === "peek-menu") {
    const dialog = openPeekDialog();
    if (dialog) {
      const menu = dialog.querySelector<HTMLElement>(`button[data-trust-center-peek-actions="${CSS.escape(target.id)}"]`);
      return menu ?? peekHeadingOrClose(dialog);
    }
    const fallbackMenu = document.querySelector<HTMLElement>(`button[data-trust-center-doc-actions="${CSS.escape(target.id)}"]`);
    if (fallbackMenu) return fallbackMenu;
  }
  if (target.kind === "peek-heading") {
    const dialog = openPeekDialog();
    if (dialog) return peekHeadingOrClose(dialog);
  }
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
 * Fill-width register layout paired with DESIGN.md patterns 1 (register + PeekPanel peek),
 * 2 (FormDrawer publish), 11 (destructive Withdraw/Turn off in MoreMenu -> ConfirmDialog),
 * and 18 (facts strip + Region).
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
  const vm = useTrustCenter(access);
  const toast = useActionToast();
  const { copy: copyPublicUrl, isCopied: isPublicUrlCopied } = useClipboard({
    announce: "Copied public Trust Center link",
  });
  const route = parseTrustCenterSearch(search);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(route.status);

  const [publishing, setPublishing] = useState(false);
  const [publishError, setPublishError] = useState("");
  const [editingSettings, setEditingSettings] = useState(false);
  const [settingsError, setSettingsError] = useState("");
  const [task, setTask] = useState<ConfirmTask>();
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();
  const headerMenuRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!focusTarget || publishing || editingSettings || task) return;
    focusElement(focusTarget)?.focus();
    setFocusTarget(undefined);
  }, [focusTarget, publishing, editingSettings, task]);

  function openPublish() {
    toast.clearFailures();
    setPublishError("");
    setPublishing(true);
  }

  function openSettings() {
    toast.clearFailures();
    setSettingsError("");
    headerMenuRef.current = document.querySelector<HTMLElement>("button[data-trust-center-header-actions]");
    setEditingSettings(true);
  }

  function openPeek(documentId: string, replace = route.documentId !== null) {
    onNavigateSearch(trustCenterSearch({ documentId, status: route.status }), { replace, settled: true });
  }

  function closePeek() {
    onNavigateSearch(trustCenterSearch({ documentId: null, status: route.status }), { unwindPeek: true, settled: true });
  }

  function setStatusFilter(status: TrustCenterDocumentFilter) {
    onNavigateSearch(trustCenterSearch({ documentId: route.documentId, status }), { replace: true, settled: true });
  }

  async function handlePublish(input: PublishDocumentInput) {
    setPublishError("");
    const result = await vm.publish(input);
    if (isTrustCenterFailure(result)) {
      if (result.message) setPublishError(result.message);
      return;
    }
    setPublishing(false);
    markSaved(result.id);
    toast.done("Document published");
    openPeek(result.id);
  }

  async function handleWithdraw(doc: TrustCenterDocument, source: WithdrawSource) {
    const nextFocus: FocusTarget = source === "peek" ? { kind: "peek-heading" } : { kind: "heading" };
    const result = await vm.withdraw(doc.id);
    if (isTrustCenterFailure(result)) {
      if (result.changed) {
        setTask(undefined);
        setFocusTarget(nextFocus);
        if (result.message) toast.failed(result.message);
      } else if (result.message) {
        setTask({ kind: "withdraw", document: doc, source, error: result.message });
      }
      return;
    }
    setTask(undefined);
    if (route.status === "all") markSaved(result.id);
    toast.done("Document withdrawn");
    setFocusTarget(nextFocus);
  }

  async function handleSaveSettings(input: EditTrustCenterSettingsInput) {
    if (!vm.overview) return;
    setSettingsError("");
    const result = await vm.updateSettings({
      subprocessorsEnabled: vm.overview.settings.subprocessorsEnabled,
      title: input.title,
      summary: input.summary,
    });
    if (isTrustCenterFailure(result)) {
      if (result.message) setSettingsError(result.message);
      else setEditingSettings(false);
      return;
    }
    setEditingSettings(false);
    setSettingsError("");
    toast.clearFailures();
    toast.done("Heading and summary saved");
    setFocusTarget({ kind: "header-menu" });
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
      <Page type="register">
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Trust Center unavailable"
          description="Could not confirm that you have program management access here. An administrator of this workspace can update your presets."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  if (!vm.overview && vm.status === "loading") {
    return <PageSkeleton kind="register" label="Loading Trust Center" />;
  }

  if (!vm.overview) {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load Trust Center"
          description="The Trust Center settings and published documents could not be retrieved. Try again."
          onRetry={vm.retry}
        />
      </Page>
    );
  }

  const { overview } = vm;
  const publicUrl = publicTrustCenterHref(overview.settings.slug);
  const fullPublicUrl = typeof window === "undefined"
    ? publicUrl
    : new URL(publicUrl, window.location.origin).href;
  const publicSummary = overview.settings.summary?.trim() || null;
  const hasVisibleSubprocessors = overview.settings.subprocessorsEnabled && overview.subprocessors.length > 0;

  async function handleCopyPublicUrl() {
    const copied = await copyPublicUrl(fullPublicUrl);
    if (!copied) toast.failed("Could not copy the public link.");
  }
  const filteredDocuments = route.status === "all"
    ? overview.documents
    : overview.documents.filter((doc) => doc.status === route.status);
  const openedDocument = route.documentId
    ? overview.documents.find((doc) => doc.id === route.documentId)
    : undefined;
  const peekNotFound = route.documentId !== null && openedDocument === undefined;
  const peekIndex = route.documentId
    ? filteredDocuments.findIndex((doc) => doc.id === route.documentId)
    : -1;
  const previousDocument = peekIndex > 0 ? filteredDocuments[peekIndex - 1] : undefined;
  const nextDocument = peekIndex >= 0 && peekIndex < filteredDocuments.length - 1
    ? filteredDocuments[peekIndex + 1]
    : undefined;

  return (
    <Page
      type="register"
      primaryAction={overview.documentStorageAvailable ? (
        <Button
          id={PUBLISH_DOCUMENT_BUTTON_ID}
          label="Publish document"
          variant="primary"
          onClick={openPublish}
        />
      ) : undefined}
      secondaryActions={(
        <>
          <Button
            label={isPublicUrlCopied ? "Copied" : "Copy link"}
            variant="secondary"
            icon={<Icon icon={isPublicUrlCopied ? "check" : "copy"} size="sm" />}
            onClick={() => void handleCopyPublicUrl()}
          />
          <PageHeaderMenu
            data-trust-center-header-actions="true"
            label="More Trust Center actions"
            items={[
              {
                label: "Edit heading and summary",
                isDisabled: vm.isUpdatingSettings,
                onClick: openSettings,
              },
              {
                label: "Open public page",
                href: publicUrl,
                target: "_blank",
                rel: "noopener noreferrer",
              },
            ]}
          />
        </>
      )}
      notice={vm.status === "error" ? (
        <PageFailure
          kind="refresh"
          headingLevel={2}
          title="Trust Center could not be refreshed"
          description={vm.loadedAt ? undefined : "Showing the last loaded Trust Center state."}
          loadedAt={vm.loadedAt || undefined}
          onRetry={vm.retry}
        />
      ) : undefined}
      facts={(
        <Facts placement="page">
          <MetadataListItem label="Public page">
            <Link href={publicUrl} target="_blank" rel="noopener noreferrer" hasUnderline>{publicUrl}</Link>
          </MetadataListItem>
          <MetadataListItem label="Published documents">
            <Text hasTabularNumbers>{overview.publishedCount}</Text>
          </MetadataListItem>
          <MetadataListItem label="Subprocessor list">
            <LifecycleText
              kind="trust_center_subprocessors"
              state={hasVisibleSubprocessors ? "shown" : "hidden"}
              detail={overview.settings.subprocessorsEnabled && overview.subprocessors.length === 0 ? "Turned on" : undefined}
            />
          </MetadataListItem>
          <MetadataListItem label="Active subprocessors">
            <Text hasTabularNumbers>{overview.subprocessors.length}</Text>
          </MetadataListItem>
        </Facts>
      )}
      overlays={(
        <>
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

          <PublishedDocumentPeek
            slug={overview.settings.slug}
            documentId={publishing ? null : route.documentId}
            document={publishing ? undefined : openedDocument}
            notFound={!publishing && peekNotFound}
            isBusy={vm.isWithdrawing}
            hasNavigation={Boolean(previousDocument || nextDocument)}
            onPrevious={previousDocument ? () => openPeek(previousDocument.id, true) : undefined}
            onNext={nextDocument ? () => openPeek(nextDocument.id, true) : undefined}
            onClose={closePeek}
            onRequestWithdraw={(doc) => {
              toast.clearFailures();
              setTask({ kind: "withdraw", document: doc, source: "peek" });
            }}
          />

          <OverlayPresence value={editingSettings ? overview.settings : null}>
            {(activeSettings) => (
              <EditTrustCenterSettingsDialog
                settings={activeSettings}
                busy={vm.isUpdatingSettings}
                error={settingsError}
                returnFocusFallbackRef={headerMenuRef}
                onClose={() => {
                  if (!vm.isUpdatingSettings) {
                    setEditingSettings(false);
                    setSettingsError("");
                    setFocusTarget({ kind: "header-menu" });
                  }
                }}
                onSubmit={(input) => void handleSaveSettings(input)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={task?.kind === "withdraw" ? task : null}>
            {(activeTask) => (
              <ConfirmDialog
                isOpen
                onClose={() => {
                  if (!vm.isWithdrawing) {
                    setTask(undefined);
                    setFocusTarget(
                      activeTask.source === "peek"
                        ? { kind: "peek-menu", id: activeTask.document.id }
                        : { kind: "menu", id: activeTask.document.id },
                    );
                  }
                }}
                title={`Withdraw ${activeTask.document.publicTitle}?`}
                error={activeTask.error}
                description="Anonymous visitors lose access to this document immediately. The evidence document stays in Evidence."
                actionLabel={activeTask.error ? "Retry" : "Withdraw document"}
                isBusy={vm.isWithdrawing}
                onConfirm={() => void handleWithdraw(activeTask.document, activeTask.source)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={task?.kind === "turn_off_subprocessors" ? task : null}>
            {(activeTask) => (
              <ConfirmDialog
                isOpen
                onClose={() => {
                  if (!vm.isUpdatingSettings) setTask(undefined);
                }}
                title="Turn off public subprocessor list?"
                error={activeTask.error}
                description="Anonymous visitors will no longer see the subprocessor list on the public Trust Center. Your vendor register is unchanged."
                actionLabel={activeTask.error ? "Retry" : "Turn off"}
                isBusy={vm.isUpdatingSettings}
                onConfirm={() => void handleTurnOffSubprocessors()}
              />
            )}
          </OverlayPresence>
        </>
      )}
    >
      <PublishedDocumentsSection
        access={access}
        documentStorageAvailable={overview.documentStorageAvailable}
        documents={overview.documents}
        withdrawnCount={overview.withdrawnCount}
        filter={route.status}
        openedId={route.documentId}
        recentlySavedRowId={recentlySavedRowId}
        onRecentlySavedEnd={clearSaved}
        onFilterChange={setStatusFilter}
        onOpenPeek={(documentId) => openPeek(documentId)}
        onRequestWithdraw={(doc) => {
          toast.clearFailures();
          setTask({ kind: "withdraw", document: doc, source: "table" });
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

      <Region title="Public heading and summary">
        <Facts placement="page">
          <MetadataListItem label="Heading">
            <WrittenText><bdi>{overview.settings.title}</bdi></WrittenText>
          </MetadataListItem>
          <MetadataListItem label="Summary">
            {publicSummary ? (
              <ProseMeasure>
                <WrittenText>{publicSummary}</WrittenText>
              </ProseMeasure>
            ) : (
              <Text color="secondary">No summary set</Text>
            )}
          </MetadataListItem>
        </Facts>
      </Region>
    </Page>
  );
}
