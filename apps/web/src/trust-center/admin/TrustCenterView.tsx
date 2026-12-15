import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { useActionToast } from "../../ui/feedback";
import { BreakAtSeparators } from "../../ui/BreakAtSeparators";
import { CopyInline } from "../../ui/Identifier";
import { DividerRows, Facts, ItemLines, Page, PageFailure, ProseMeasure } from "../../ui/layout";
import { useRecentlySavedRow } from "../../ui/motion/useRecentlySavedRow";
import { ConfirmDialog, ReasonDialog } from "../../ui/overlay/Dialogs";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { Region } from "../../ui/Region";
import { PageSkeleton } from "../../ui/states/PageSkeleton";
import { WrittenText } from "../../ui/WrittenText";
import type { NavigateSearchOptions } from "../../workspace-session/useWorkspaceNavigation";
import type {
  FrameworkSetting,
  PublishDocumentInput,
  TrustCenterAccessRequest,
  TrustCenterDocument,
  TrustCenterDocumentFilter,
} from "../types";
import AccessLinkDialog from "./AccessLinkDialog";
import AccessRequestsSection from "./AccessRequestsSection";
import ApproveAccessDialog from "./ApproveAccessDialog";
import EditAccessSettingsDialog, { type EditAccessSettingsInput } from "./EditAccessSettingsDialog";
import EditContactDialog, { type EditContactInput } from "./EditContactDialog";
import EditFrameworksDialog from "./EditFrameworksDialog";
import FrameworksSection from "./FrameworksSection";
import ReadyToPublishSection, { type ReadyStep } from "./ReadyToPublishSection";
import { isDecisionFailure, useAccessRequests } from "./useAccessRequests";
import EditPublishedDocumentDialog, {
  type EditPublishedDocumentInput,
} from "./EditPublishedDocumentDialog";
import EditTrustCenterSettingsDialog, {
  type EditTrustCenterSettingsInput,
} from "./EditTrustCenterSettingsDialog";
import PublishDocumentDrawer from "./PublishDocumentDrawer";
import PublishNewerVersionDialog from "./PublishNewerVersionDialog";
import PublishedDocumentPeek, { TRUST_CENTER_PEEK_ID } from "./PublishedDocumentPeek";
import PublishedDocumentsSection from "./PublishedDocumentsSection";
import { parseTrustCenterSearch, trustCenterSearch } from "./route";
import SubprocessorsSection from "./SubprocessorsSection";
import { isTrustCenterFailure, useTrustCenter } from "./useTrustCenter";
import { PageUnavailable } from "../../routes/ViewUnavailable";

export const PUBLISH_DOCUMENT_BUTTON_ID = "publish-trust-center-document";
export const EDIT_TRUST_CENTER_SETTINGS_BUTTON_ID = "edit-trust-center-settings";
export const EDIT_ACCESS_SETTINGS_BUTTON_ID = "edit-trust-center-access";
export const EDIT_CONTACT_BUTTON_ID = "edit-trust-center-contact";

type AccessTask =
  | { kind: "approve"; request: TrustCenterAccessRequest; error?: string }
  | { kind: "decline"; request: TrustCenterAccessRequest; error?: string }
  | { kind: "revoke"; request: TrustCenterAccessRequest; error?: string };

type ActionSource = "table" | "peek";

type ConfirmTask =
  | { kind: "withdraw"; document: TrustCenterDocument; source: ActionSource; error?: string }
  | { kind: "turn_off_subprocessors"; error?: string };

type EditDocumentTask =
  | { kind: "edit"; document: TrustCenterDocument; source: ActionSource }
  | { kind: "newer_version"; document: TrustCenterDocument; source: ActionSource };

type FocusTarget =
  | { kind: "publish" }
  | { kind: "edit-settings" }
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
  if (target.kind === "edit-settings") return document.getElementById(EDIT_TRUST_CENTER_SETTINGS_BUTTON_ID);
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
  const requestsVm = useAccessRequests(access);
  const toast = useActionToast();
  const route = parseTrustCenterSearch(search);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(route.status);

  const [publishing, setPublishing] = useState(false);
  const [publishError, setPublishError] = useState("");
  const [editingSettings, setEditingSettings] = useState(false);
  const [settingsError, setSettingsError] = useState("");
  const [editDocTask, setEditDocTask] = useState<EditDocumentTask>();
  const [editDocError, setEditDocError] = useState("");
  const [task, setTask] = useState<ConfirmTask>();
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();
  const [accessTask, setAccessTask] = useState<AccessTask>();
  const [declineReason, setDeclineReason] = useState("");
  const [issuedLink, setIssuedLink] = useState<{ request: TrustCenterAccessRequest; link: string }>();
  const [editingAccess, setEditingAccess] = useState(false);
  const [accessSettingsError, setAccessSettingsError] = useState("");
  const [editingContact, setEditingContact] = useState(false);
  const [contactError, setContactError] = useState("");
  const [editingFrameworks, setEditingFrameworks] = useState(false);
  const [frameworksError, setFrameworksError] = useState("");
  const editSettingsRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!focusTarget || publishing || editingSettings || editDocTask || task) return;
    focusElement(focusTarget)?.focus();
    setFocusTarget(undefined);
  }, [focusTarget, publishing, editingSettings, editDocTask, task]);

  function openPublish() {
    toast.clearFailures();
    setPublishError("");
    setPublishing(true);
  }

  function openSettings() {
    toast.clearFailures();
    setSettingsError("");
    editSettingsRef.current = document.getElementById(EDIT_TRUST_CENTER_SETTINGS_BUTTON_ID);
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

  async function handleWithdraw(doc: TrustCenterDocument, source: ActionSource) {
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

  async function handleEditPublishedDocument(
    doc: TrustCenterDocument,
    source: ActionSource,
    input: EditPublishedDocumentInput,
  ) {
    setEditDocError("");
    const result = await vm.updateDocument({
      id: doc.id,
      publicTitle: input.publicTitle,
      publicSummary: input.publicSummary,
      access: input.access,
    });
    if (isTrustCenterFailure(result)) {
      if (result.changed) {
        setEditDocTask(undefined);
        setEditDocError("");
        if (result.message) toast.failed(result.message);
        setFocusTarget(source === "peek" ? { kind: "peek-heading" } : { kind: "heading" });
      } else if (result.message) {
        setEditDocError(result.message);
      } else {
        setEditDocTask(undefined);
      }
      return;
    }
    setEditDocTask(undefined);
    setEditDocError("");
    markSaved(result.id);
    toast.clearFailures();
    toast.done("Published document updated");
    setFocusTarget(source === "peek" ? { kind: "peek-menu", id: result.id } : { kind: "menu", id: result.id });
  }

  async function handlePublishNewerVersion(
    doc: TrustCenterDocument,
    source: ActionSource,
    input: { version: number; confirmNonPublicDisclosure?: boolean },
  ) {
    setEditDocError("");
    const result = await vm.updateDocument({
      id: doc.id,
      version: input.version,
      confirmNonPublicDisclosure: input.confirmNonPublicDisclosure,
    });
    if (isTrustCenterFailure(result)) {
      if (result.changed) {
        setEditDocTask(undefined);
        setEditDocError("");
        if (result.message) toast.failed(result.message);
        setFocusTarget(source === "peek" ? { kind: "peek-heading" } : { kind: "heading" });
      } else if (result.message) {
        setEditDocError(result.message);
      } else {
        setEditDocTask(undefined);
      }
      return;
    }
    setEditDocTask(undefined);
    setEditDocError("");
    markSaved(result.id);
    toast.clearFailures();
    toast.done("Document version updated");
    setFocusTarget(source === "peek" ? { kind: "peek-menu", id: result.id } : { kind: "menu", id: result.id });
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
    setFocusTarget({ kind: "edit-settings" });
  }

  async function handleAccessDecision(
    request: TrustCenterAccessRequest,
    action: "approve" | "decline" | "revoke" | "link",
    extra: { days?: number; reason?: string } = {},
  ) {
    const result = await requestsVm.decide({ id: request.id, action, ...extra });
    if (isDecisionFailure(result)) {
      if (result.changed || action === "link") {
        setAccessTask(undefined);
        toast.failed(result.message);
      } else {
        setAccessTask({ kind: action, request, error: result.message });
      }
      return;
    }
    setAccessTask(undefined);
    setDeclineReason("");
    toast.clearFailures();
    if (result.accessUrl) {
      setIssuedLink({ request: result.request, link: result.accessUrl });
      return;
    }
    toast.done(action === "decline" ? "Request declined" : "Access revoked");
  }

  async function handleSaveAccessSettings(input: EditAccessSettingsInput) {
    if (!vm.overview) return;
    setAccessSettingsError("");
    const result = await vm.updateSettings({
      subprocessorsEnabled: vm.overview.settings.subprocessorsEnabled,
      ndaText: input.ndaText,
      accessDays: input.accessDays,
      autoApproveDomains: input.autoApproveDomains,
    });
    if (isTrustCenterFailure(result)) {
      if (result.message) setAccessSettingsError(result.message);
      else setEditingAccess(false);
      return;
    }
    setEditingAccess(false);
    toast.clearFailures();
    toast.done("Access settings saved");
  }

  async function handleSaveContact(input: EditContactInput) {
    if (!vm.overview) return;
    setContactError("");
    const result = await vm.updateSettings({
      subprocessorsEnabled: vm.overview.settings.subprocessorsEnabled,
      contactEmail: input.contactEmail,
      privacyUrl: input.privacyUrl,
      links: input.links,
    });
    if (isTrustCenterFailure(result)) {
      if (result.message) setContactError(result.message);
      else setEditingContact(false);
      return;
    }
    setEditingContact(false);
    toast.clearFailures();
    toast.done("Contact and links saved");
  }

  async function handleSaveFrameworks(frameworks: FrameworkSetting[]) {
    if (!vm.overview) return;
    setFrameworksError("");
    const result = await vm.updateSettings({
      subprocessorsEnabled: vm.overview.settings.subprocessorsEnabled,
      frameworks,
    });
    if (isTrustCenterFailure(result)) {
      if (result.message) setFrameworksError(result.message);
      else setEditingFrameworks(false);
      return;
    }
    setEditingFrameworks(false);
    toast.clearFailures();
    toast.done("Framework status saved");
  }

  function openReadyStep(step: ReadyStep) {
    toast.clearFailures();
    if (step === "summary") {
      openSettings();
    } else {
      setContactError("");
      setEditingContact(true);
    }
  }

  async function handleFrameworks(enabled: boolean) {
    if (!vm.overview) return;
    const result = await vm.updateSettings({
      subprocessorsEnabled: vm.overview.settings.subprocessorsEnabled,
      frameworksEnabled: enabled,
    });
    if (isTrustCenterFailure(result)) {
      if (result.message) toast.failed(result.message, { retry: () => void handleFrameworks(enabled) });
      return;
    }
    toast.clearFailures();
    toast.done(enabled ? "Framework list turned on" : "Framework list turned off");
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
        <PageUnavailable />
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
  const fullPublicUrl = overview.settings.publicUrl;
  const publicSummary = overview.settings.summary?.trim() || null;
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
            <CopyInline
              value={fullPublicUrl}
              label="link"
              announce="Copied public Trust Center link"
              onCopyFailed={() => toast.failed("Could not copy the public link.")}
            >
              <Link href={fullPublicUrl} target="_blank" rel="noopener noreferrer">
                <BreakAtSeparators value={fullPublicUrl} />
              </Link>
            </CopyInline>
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
            onAccessChange={onAccessChange}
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
            isBusy={vm.isWithdrawing || vm.isUpdatingDocument}
            hasNavigation={Boolean(previousDocument || nextDocument)}
            onPrevious={previousDocument ? () => openPeek(previousDocument.id, true) : undefined}
            onNext={nextDocument ? () => openPeek(nextDocument.id, true) : undefined}
            onClose={closePeek}
            onRequestEdit={(doc) => {
              toast.clearFailures();
              setEditDocError("");
              setEditDocTask({ kind: "edit", document: doc, source: "peek" });
            }}
            onRequestNewerVersion={(doc) => {
              toast.clearFailures();
              setEditDocError("");
              setEditDocTask({ kind: "newer_version", document: doc, source: "peek" });
            }}
            onRequestWithdraw={(doc) => {
              toast.clearFailures();
              setTask({ kind: "withdraw", document: doc, source: "peek" });
            }}
          />

          <OverlayPresence value={editDocTask?.kind === "edit" ? editDocTask : null}>
            {(activeTask) => (
              <EditPublishedDocumentDialog
                document={activeTask.document}
                busy={vm.isUpdatingDocument}
                error={editDocError}
                onClose={() => {
                  if (!vm.isUpdatingDocument) {
                    setEditDocTask(undefined);
                    setEditDocError("");
                    setFocusTarget(
                      activeTask.source === "peek"
                        ? { kind: "peek-menu", id: activeTask.document.id }
                        : { kind: "menu", id: activeTask.document.id },
                    );
                  }
                }}
                onSubmit={(input) => void handleEditPublishedDocument(activeTask.document, activeTask.source, input)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={editDocTask?.kind === "newer_version" ? editDocTask : null}>
            {(activeTask) => (
              <PublishNewerVersionDialog
                access={access}
                document={activeTask.document}
                busy={vm.isUpdatingDocument}
                error={editDocError}
                onAccessChange={onAccessChange}
                onClose={() => {
                  if (!vm.isUpdatingDocument) {
                    setEditDocTask(undefined);
                    setEditDocError("");
                    setFocusTarget(
                      activeTask.source === "peek"
                        ? { kind: "peek-menu", id: activeTask.document.id }
                        : { kind: "menu", id: activeTask.document.id },
                    );
                  }
                }}
                onSubmit={(input) => void handlePublishNewerVersion(activeTask.document, activeTask.source, input)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={editingSettings ? overview.settings : null}>
            {(activeSettings) => (
              <EditTrustCenterSettingsDialog
                settings={activeSettings}
                busy={vm.isUpdatingSettings}
                error={settingsError}
                returnFocusFallbackRef={editSettingsRef}
                onClose={() => {
                  if (!vm.isUpdatingSettings) {
                    setEditingSettings(false);
                    setSettingsError("");
                    setFocusTarget({ kind: "edit-settings" });
                  }
                }}
                onSubmit={(input) => void handleSaveSettings(input)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={accessTask?.kind === "approve" ? accessTask : null}>
            {(activeTask) => (
              <ApproveAccessDialog
                request={activeTask.request}
                defaultDays={overview.settings.accessDays ?? 30}
                ndaSet={Boolean(overview.settings.ndaText)}
                busy={requestsVm.isDeciding}
                error={activeTask.error ?? ""}
                onClose={() => { if (!requestsVm.isDeciding) setAccessTask(undefined); }}
                onSubmit={(days) => void handleAccessDecision(activeTask.request, "approve", { days })}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={accessTask?.kind === "decline" ? accessTask : null}>
            {(activeTask) => (
              <ReasonDialog
                title={`Decline the request from ${activeTask.request.requesterName}?`}
                consequence="No link is created. The request stays in the list as declined; the visitor is not told automatically."
                reasonLabel="Note for your team"
                reasonValue={declineReason}
                onReasonChange={setDeclineReason}
                isReasonOptional
                actionLabel={activeTask.error ? "Retry" : "Decline request"}
                isSubmitting={requestsVm.isDeciding}
                error={activeTask.error}
                onClose={() => {
                  if (!requestsVm.isDeciding) {
                    setAccessTask(undefined);
                    setDeclineReason("");
                  }
                }}
                onSubmit={() => void handleAccessDecision(activeTask.request, "decline", { reason: declineReason.trim() || undefined })}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={accessTask?.kind === "revoke" ? accessTask : null}>
            {(activeTask) => (
              <ConfirmDialog
                isOpen
                onClose={() => { if (!requestsVm.isDeciding) setAccessTask(undefined); }}
                title={`Revoke access for ${activeTask.request.requesterName}?`}
                error={activeTask.error}
                description="Their link stops working at once. The request, its accepted agreement and its downloads stay on record."
                actionLabel={activeTask.error ? "Retry" : "Revoke access"}
                isBusy={requestsVm.isDeciding}
                onConfirm={() => void handleAccessDecision(activeTask.request, "revoke")}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={issuedLink ?? null}>
            {(issued) => (
              <AccessLinkDialog
                request={issued.request}
                link={issued.link}
                trustCenterTitle={overview.settings.title}
                onClose={() => setIssuedLink(undefined)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={editingAccess ? overview.settings : null}>
            {(activeSettings) => (
              <EditAccessSettingsDialog
                settings={activeSettings}
                emailAvailable={overview.emailAvailable}
                busy={vm.isUpdatingSettings}
                error={accessSettingsError}
                onClose={() => {
                  if (!vm.isUpdatingSettings) {
                    setEditingAccess(false);
                    setAccessSettingsError("");
                  }
                }}
                onSubmit={(input) => void handleSaveAccessSettings(input)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={editingContact ? overview.settings : null}>
            {(activeSettings) => (
              <EditContactDialog
                settings={activeSettings}
                busy={vm.isUpdatingSettings}
                error={contactError}
                onClose={() => {
                  if (!vm.isUpdatingSettings) {
                    setEditingContact(false);
                    setContactError("");
                  }
                }}
                onSubmit={(input) => void handleSaveContact(input)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={editingFrameworks ? overview.frameworks : null}>
            {(activeFrameworks) => (
              <EditFrameworksDialog
                frameworks={activeFrameworks}
                documents={overview.documents}
                busy={vm.isUpdatingSettings}
                error={frameworksError}
                onClose={() => {
                  if (!vm.isUpdatingSettings) {
                    setEditingFrameworks(false);
                    setFrameworksError("");
                  }
                }}
                onSubmit={(frameworks) => void handleSaveFrameworks(frameworks)}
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
                description={overview.subprocessors.length > 0
                  ? "Anonymous visitors will no longer see the subprocessor list on the public Trust Center. Your vendor register is unchanged."
                  : "No subprocessors are currently shown on the public Trust Center. Turning this off stops future in-use subprocessors from appearing until you turn it back on."}
                actionLabel={activeTask.error ? "Retry" : "Turn off"}
                actionVariant={overview.subprocessors.length > 0 ? "destructive" : "primary"}
                isBusy={vm.isUpdatingSettings}
                onConfirm={() => void handleTurnOffSubprocessors()}
              />
            )}
          </OverlayPresence>
        </>
      )}
    >
      <ReadyToPublishSection
        overview={overview}
        busy={vm.isUpdatingSettings}
        onOpen={openReadyStep}
      />

      <PublishedDocumentsSection
        access={access}
        documentStorageAvailable={overview.documentStorageAvailable}
        documents={overview.documents}
        filter={route.status}
        openedId={route.documentId}
        recentlySavedRowId={recentlySavedRowId}
        onRecentlySavedEnd={clearSaved}
        onFilterChange={setStatusFilter}
        onOpenPeek={(documentId) => openPeek(documentId)}
        onRequestEdit={(doc) => {
          toast.clearFailures();
          setEditDocError("");
          setEditDocTask({ kind: "edit", document: doc, source: "table" });
        }}
        onRequestNewerVersion={(doc) => {
          toast.clearFailures();
          setEditDocError("");
          setEditDocTask({ kind: "newer_version", document: doc, source: "table" });
        }}
        onRequestWithdraw={(doc) => {
          toast.clearFailures();
          setTask({ kind: "withdraw", document: doc, source: "table" });
        }}
      />

      <AccessRequestsSection
        requests={requestsVm.requests}
        status={requestsVm.status}
        hasOnRequestDocuments={overview.documents.some((doc) => doc.status === "published" && doc.access === "on_request")}
        busy={requestsVm.isDeciding}
        onRetry={requestsVm.retry}
        onApprove={(request) => { toast.clearFailures(); setAccessTask({ kind: "approve", request }); }}
        onDecline={(request) => { toast.clearFailures(); setDeclineReason(""); setAccessTask({ kind: "decline", request }); }}
        onNewLink={(request) => void handleAccessDecision(request, "link")}
        onRevoke={(request) => { toast.clearFailures(); setAccessTask({ kind: "revoke", request }); }}
      />

      <Region
        title="Access to private documents"
        actions={(
          <Button
            id={EDIT_ACCESS_SETTINGS_BUTTON_ID}
            label="Edit"
            variant="secondary"
            isDisabled={vm.isUpdatingSettings}
            onClick={() => {
              toast.clearFailures();
              setAccessSettingsError("");
              setEditingAccess(true);
            }}
          />
        )}
      >
        <Facts placement="page">
          <MetadataListItem label="Confidentiality agreement">
            {overview.settings.ndaText ? (
              <Text>Version {overview.settings.ndaVersion}, accepted before each first download</Text>
            ) : (
              <Text color="secondary">Not set</Text>
            )}
          </MetadataListItem>
          <MetadataListItem label="Links stay open">
            <Text>{overview.settings.accessDays ?? 30} days by default</Text>
          </MetadataListItem>
          <MetadataListItem label="Approve on arrival">
            {overview.settings.autoApproveDomains.length > 0 ? (
              <ItemLines
                lead={<Text><bdi>{overview.settings.autoApproveDomains.join(", ")}</bdi></Text>}
                supporting={overview.emailAvailable ? undefined : "Waits for you until this server can send email"}
              />
            ) : (
              <Text color="secondary">Every request waits for you</Text>
            )}
          </MetadataListItem>
        </Facts>
      </Region>

      <FrameworksSection
        enabled={overview.settings.frameworksEnabled ?? false}
        frameworks={overview.frameworks ?? []}
        documents={overview.documents}
        busy={vm.isUpdatingSettings}
        onTurnOn={() => void handleFrameworks(true)}
        onTurnOff={() => void handleFrameworks(false)}
        onEdit={() => {
          toast.clearFailures();
          setFrameworksError("");
          setEditingFrameworks(true);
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

      <Region
        title="Public heading and summary"
        actions={(
          <Button
            id={EDIT_TRUST_CENTER_SETTINGS_BUTTON_ID}
            label="Edit"
            variant="secondary"
            isDisabled={vm.isUpdatingSettings}
            onClick={openSettings}
          />
        )}
      >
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

      <Region
        title="Contact and links"
        actions={(
          <Button
            id={EDIT_CONTACT_BUTTON_ID}
            label="Edit"
            variant="secondary"
            isDisabled={vm.isUpdatingSettings}
            onClick={() => {
              toast.clearFailures();
              setContactError("");
              setEditingContact(true);
            }}
          />
        )}
      >
        <Facts placement="page">
          <MetadataListItem label="Contact email">
            {overview.settings.contactEmail
              ? <Text><bdi>{overview.settings.contactEmail}</bdi></Text>
              : <Text color="secondary">No contact email</Text>}
          </MetadataListItem>
          <MetadataListItem label="Privacy notice">
            {overview.settings.privacyUrl ? (
              <Link href={overview.settings.privacyUrl} target="_blank" rel="noopener noreferrer">
                <BreakAtSeparators value={overview.settings.privacyUrl} />
              </Link>
            ) : <Text color="secondary">No privacy notice</Text>}
          </MetadataListItem>
          <MetadataListItem label="Links">
            {overview.settings.links.length > 0 ? (
              <DividerRows as="ul" aria-label="Links on the public page">
                {overview.settings.links.map((link, index) => (
                  <Link key={`${index}:${link.url}`} href={link.url} target="_blank" rel="noopener noreferrer">
                    <bdi>{link.label}</bdi>
                  </Link>
                ))}
              </DividerRows>
            ) : <Text color="secondary">No links</Text>}
          </MetadataListItem>
        </Facts>
      </Region>
    </Page>
  );
}
