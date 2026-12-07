import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { HStack } from "@astryxdesign/core/HStack";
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
const WIDE_QUERY = "(width >= 64rem)";

type WithdrawSource = "table" | "peek";

type ConfirmTask =
  | { kind: "withdraw"; document: TrustCenterDocument; source: WithdrawSource; error?: string }
  | { kind: "turn_off_subprocessors"; error?: string };

type FocusTarget =
  | { kind: "publish" }
  | { kind: "menu"; id: string }
  | { kind: "peek-menu"; id: string }
  | { kind: "peek-heading" }
  | { kind: "heading" };

function openPeekDialog(): HTMLDialogElement | null {
  return document
    .querySelector<HTMLElement>('[data-trust-center-peek="true"]')
    ?.closest<HTMLDialogElement>("dialog[open]") ?? null;
}

function peekHeadingOrClose(dialog: HTMLDialogElement): HTMLElement | null {
  const heading = dialog.querySelector<HTMLElement>("h2");
  if (heading) {
    if (!heading.hasAttribute("tabindex")) heading.tabIndex = -1;
    return heading;
  }
  return dialog.querySelector<HTMLElement>('button[aria-label="Close"]');
}

function focusElement(target: FocusTarget): HTMLElement | null {
  if (target.kind === "publish") return document.getElementById(PUBLISH_DOCUMENT_BUTTON_ID);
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
 * Fill-width register layout (`table-filter` inside WorkspaceShell's `.evidence-page`, with
 * `table-page`'s top-labeled multi-column facts strip spanning 4 columns at wide, 2x2 at medium,
 * and 1x4 when stacked) paired with DESIGN.md patterns 1 (register + InfoDrawer peek),
 * 2 (FormDrawer publish), 11 (destructive Withdraw/Turn off in MoreMenu -> AlertDialog),
 * and 18 (facts strip + ActionRegion).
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
  const isWide = useMediaQuery(WIDE_QUERY);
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
    toast.done("Document withdrawn");
    setFocusTarget(nextFocus);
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

  return (
    <>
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

      <VStack gap={6}>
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
          <MetadataList
            columns={isWide ? 4 : isStacked ? "single" : 2}
            orientation="vertical"
            label={{ position: "top" }}
          >
            <MetadataListItem label="Public page">
              <Link href={publicUrl} hasUnderline>{publicUrl}</Link>
            </MetadataListItem>
            <MetadataListItem label="Published documents">
              {isStacked ? (
                <HStack minHeight="var(--spacing-11)" vAlign="center">
                  <Text hasTabularNumbers>{overview.publishedCount}</Text>
                </HStack>
              ) : (
                <Text hasTabularNumbers>{overview.publishedCount}</Text>
              )}
            </MetadataListItem>
            <MetadataListItem label="Subprocessor list">
              {isStacked ? (
                <HStack minHeight="var(--spacing-11)" vAlign="center">
                  <LifecycleText kind="test" state={overview.settings.subprocessorsEnabled ? "enabled" : "disabled"} />
                </HStack>
              ) : (
                <LifecycleText kind="test" state={overview.settings.subprocessorsEnabled ? "enabled" : "disabled"} />
              )}
            </MetadataListItem>
            <MetadataListItem label="Active subprocessors">
              {isStacked ? (
                <HStack minHeight="var(--spacing-11)" vAlign="center">
                  <Text hasTabularNumbers>{overview.subprocessors.length}</Text>
                </HStack>
              ) : (
                <Text hasTabularNumbers>{overview.subprocessors.length}</Text>
              )}
            </MetadataListItem>
          </MetadataList>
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
            setTask({ kind: "withdraw", document: doc, source: "table" });
          }}
        />

        <Divider />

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
      </VStack>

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
            setTask({ kind: "withdraw", document: doc, source: "peek" });
          }}
        />
      )}

      {task?.kind === "withdraw" && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => {
            if (!open && !vm.isWithdrawing) {
              setTask(undefined);
              setFocusTarget(
                task.source === "peek"
                  ? { kind: "peek-menu", id: task.document.id }
                  : { kind: "menu", id: task.document.id },
              );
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
          onAction={() => void handleWithdraw(task.document, task.source)}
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
    </>
  );
}
