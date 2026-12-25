import { useListSearch } from "../../routes/useListSearch";
import { formatCount } from "../../ui/format";
import { useIsNarrow } from "../../ui/breakpoints";
import { useClipboard } from "@astryxdesign/core/hooks";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { publicAccentSwatch } from "../../appearance";
import type { ApiError, WorkspaceAccess } from "../../api";
import { useActionToast } from "../../ui/feedback";
import { BreakAtSeparators } from "../../ui/BreakAtSeparators";
import { CopyInline, Identifier } from "../../ui/Identifier";
import { DateText } from "../../ui/DateText";
import { TrustStatus } from "../TrustStatus";
import { AccentSwatch, Actions, DividerRows, EmptyState, FilterBar, Facts, FaviconPreview, InlineFact, InlineFacts, InlineRow, ItemLines, Page, PageFailure, ProseMeasure, ListRow, Rows, TextLink } from "../../ui/layout";
import { useRecentlySavedRow } from "../../ui/motion/useRecentlySavedRow";
import { ConfirmDialog, ReasonDialog } from "../../ui/overlay/Dialogs";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { Region } from "../../ui/Region";
import { PUBLIC_MAIL_DOMAINS } from "../../shared/publicMailDomains";
import { Notice } from "../../ui/states";
import { PageSkeleton } from "../../ui/states/PageSkeleton";
import { WrittenText } from "../../ui/WrittenText";
import { meets } from "../../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../../workspace-session/useWorkspaceNavigation";
import {
  brandAccentLabels,
  pageDesignLabels,
  requesterLabel,
  type CustomDomain,
  TRUST_CENTER_FAQ_MAX,
  type FrameworkSetting,
  type PublishDocumentInput,
  type PublicSection,
  type TrustCenterFaq,
  type TrustCenterAccessRequest,
  type TrustCenterDocument,
  type TrustCenterDocumentFilter,
  type TrustCenterOverview,
  type AccessLinkEmail,
  type UnprovenStatus,
  TRUST_CENTER_TITLE_MAX_CHARS,
} from "../types";
import { WithdrawDocumentDialog } from "./WithdrawDocumentDialog";
import AccessLinkDialog from "./AccessLinkDialog";
import AccessRequestsSection from "./AccessRequestsSection";
import ApproveAccessDialog from "./ApproveAccessDialog";
import EditAccessSettingsDialog, { type EditAccessSettingsInput } from "./EditAccessSettingsDialog";
import EditContactDialog, { type EditContactInput } from "./EditContactDialog";
import EditCustomDomainDialog from "./EditCustomDomainDialog";
import { CommitmentsRegion } from "./CommitmentsRegion";
import { PREVIEW_LINES } from "./constants";
import EditFaqDialog from "./EditFaqDialog";
import EditFrameworksDialog from "./EditFrameworksDialog";
import FrameworksSection from "./FrameworksSection";
import ReadyToPublishSection, { STARTING_HEADING, type ReadyStep } from "./ReadyToPublishSection";
import type { AccessRequestAction } from "../transport";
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
import { AreaNav } from "../../ui/layout";
import { SettingRow, ToggleRow, ToggleRows } from "../../ui/layout/SettingRow";
import { stopUnlessDeferred } from "../../ui/overlay/formAuthGuard";
import PoliciesPage from "./PoliciesPage";
import UpdatesPage from "./UpdatesPage";
import { parseTrustCenterSearch, sections, trustCenterHref, trustCenterSearch } from "./route";
import SubprocessorsSection from "./SubprocessorsSection";
import { withItem, withItemMoved, type ListedItem } from "./listChange";
import { isTrustCenterFailure, useTrustCenter, type TrustCenterFailure } from "./useTrustCenter";
import { PageUnavailable } from "../../routes/ViewUnavailable";

export const PUBLISH_DOCUMENT_BUTTON_ID = "publish-trust-center-document";
export const EDIT_TRUST_CENTER_SETTINGS_BUTTON_ID = "edit-trust-center-settings";
export const EDIT_ACCESS_SETTINGS_BUTTON_ID = "edit-trust-center-access";
export const EDIT_CONTACT_BUTTON_ID = "edit-trust-center-contact";
/** The sections an operator can leave off the public page without deleting what they hold, in page order. */
const PUBLIC_SECTION_ROWS: readonly PublicSection[] = ["commitments", "faqs", "links"];

export const EDIT_FAQS_BUTTON_ID = "edit-trust-center-faqs";
/** Whether the server will skip the agreement for this address: the address itself or its domain is listed. */
function onSkipList(email: string, exempt: readonly string[]): boolean {
  const address = email.trim().toLowerCase();
  const domain = address.slice(address.lastIndexOf("@") + 1);
  return exempt.some((entry) => entry.includes("@") ? entry === address : entry === domain);
}

export const EDIT_CUSTOM_DOMAIN_BUTTON_ID = "edit-trust-center-custom-domain";

type AccessTask =
  | { kind: "approve"; request: TrustCenterAccessRequest; error?: string }
  | { kind: "decline"; request: TrustCenterAccessRequest; error?: string }
  | { kind: "revoke"; request: TrustCenterAccessRequest; error?: string }
  | { kind: "erase-requester"; request: TrustCenterAccessRequest; error?: string };

/** Waiting requests to decline together; `searching` when the search leaves others out. */
type DecliningWaiting = { requests: readonly TrustCenterAccessRequest[]; searching: boolean; error?: string };

type ActionSource = "table" | "peek";

/** A host name is pointed at with a CNAME record; an IPv4 or IPv6 address needs an A or AAAA record. */
/** Whether the organisation still has a DNS record to publish: the proof, or the one that points the domain here. */
function domainRecordsNeeded(customDomain: CustomDomain): boolean {
  return !customDomain.verifiedAt || customDomain.certificate === "wrong_address";
}

/**
 * DESIGN.md §2.4 one fact, one mark: where the address stands on its way to being served. On a server that gets
 * certificates itself the mark follows the certificate; elsewhere it stops at the verification.
 */
function CustomDomainStatus({ customDomain }: { customDomain: CustomDomain }) {
  const { t } = useTranslation("trust-center");
  if (!customDomain.verifiedAt) {
    return (
      <TrustStatus
        kind="trust_center_domain"
        state="unverified"
        detail={customDomain.checkedAt ? <>{t("domain.checked")} <DateText value={customDomain.checkedAt} withTime /></> : undefined}
      />
    );
  }
  switch (customDomain.certificate) {
    case "wrong_address":
      return <TrustStatus kind="trust_center_domain" state="not_reachable" detail={t("domain.wrongAddress", { kind: aliasRecordKind(customDomain.aliasTarget) })} />;
    case "refused":
      return <TrustStatus kind="trust_center_domain" state="certificate_refused" detail={t("domain.refused")} />;
    case "waiting":
      return <TrustStatus kind="trust_center_domain" state="certificate_pending" detail={t("domain.pending")} />;
    case "ready":
      // The server starts serving within seconds of the certificate.
      return customDomain.serving
        ? <TrustStatus kind="trust_center_domain" state="live" />
        : <TrustStatus kind="trust_center_domain" state="certificate_pending" detail={t("domain.pending")} />;
    default:
      return <TrustStatus kind="trust_center_domain" state="verified" detail={customDomain.serving ? t("domain.served") : t("domain.redirect")} />;
  }
}

function aliasRecordKind(target: string): "A" | "AAAA" | "CNAME" {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(target)) return "A";
  if (target.includes(":") || target.startsWith("[")) return "AAAA";
  return "CNAME";
}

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
  return dialog.querySelector<HTMLElement>("button[data-peek-close]");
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
  const { t: tc } = useTranslation("trust-center");
  const clipboard = useClipboard({ announce: tc("embed.copied") });
  const vm = useTrustCenter(access);
  const { t } = useTranslation("trust-updates");
  const toast = useActionToast();
  const route = parseTrustCenterSearch(search);
  const narrow = useIsNarrow();
  const list = useListSearch(route.section === "branding" ? tc("searchFaqs") : tc("searchDocuments"));
  const requestsVm = useAccessRequests(access, route.section === "access");
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(route.status);

  const [publishing, setPublishing] = useState(false);
  const [publishError, setPublishError] = useState("");
  const [editingSettings, setEditingSettings] = useState(false);
  const [suggestedTitle, setSuggestedTitle] = useState<string>();
  const [settingsError, setSettingsError] = useState("");
  const [editDocTask, setEditDocTask] = useState<EditDocumentTask>();
  const [editDocError, setEditDocError] = useState("");
  const [task, setTask] = useState<ConfirmTask>();
  /** Open while the operator decides whether an encrypted PDF is shared on request as uploaded. */
  const [unstampedQuestion, setUnstampedQuestion] = useState<{ answer: (share: boolean) => void }>();
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();
  const [accessTask, setAccessTask] = useState<AccessTask>();
  const [decliningWaiting, setDecliningWaiting] = useState<DecliningWaiting>();
  const [declineReason, setDeclineReason] = useState("");
  const [issuedLink, setIssuedLink] = useState<{ request: TrustCenterAccessRequest; link: string; email: AccessLinkEmail }>();
  const [editingAccess, setEditingAccess] = useState(false);
  const [accessSettingsError, setAccessSettingsError] = useState("");
  const [editingContact, setEditingContact] = useState(false);
  const [contactError, setContactError] = useState("");
  const [editingFrameworks, setEditingFrameworks] = useState(false);
  const [frameworksError, setFrameworksError] = useState("");
  /** The question being edited as it was when the form opened, or "new" for one being added. */
  const [editingFaq, setEditingFaq] = useState<ListedItem<TrustCenterFaq> | "new">();
  const [removingFaq, setRemovingFaq] = useState<ListedItem<TrustCenterFaq>>();
  const [faqsError, setFaqsError] = useState("");
  const [editingDomain, setEditingDomain] = useState(false);
  const [domainError, setDomainError] = useState("");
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

  function openSettings(title?: string) {
    toast.clearFailures();
    setSettingsError("");
    setSuggestedTitle(title);
    editSettingsRef.current = document.getElementById(EDIT_TRUST_CENTER_SETTINGS_BUTTON_ID);
    setEditingSettings(true);
  }

  function openPeek(documentId: string, replace = route.documentId !== null) {
    onNavigateSearch(trustCenterSearch({ ...route, documentId }), { replace, settled: true });
  }

  function closePeek() {
    onNavigateSearch(trustCenterSearch({ ...route, documentId: null }), { unwindPeek: true, settled: true });
  }

  function setStatusFilter(status: TrustCenterDocumentFilter, q = list.q) {
    onNavigateSearch(trustCenterSearch({ ...route, status, q }), { replace: true, settled: true });
  }

  /**
   * Saves a publication. An encrypted PDF cannot carry the line that names its requester, so when the server refuses
   * one for that, the operator is asked whether to share it as uploaded, and it is saved again only on a yes.
   */
  async function savePublication(
    save: (consent: { allowUnstamped?: true }) => Promise<TrustCenterDocument | TrustCenterFailure>,
  ): Promise<TrustCenterDocument | TrustCenterFailure> {
    const result = await save({});
    if (!isTrustCenterFailure(result) || !result.encrypted) return result;
    const share = await new Promise<boolean>((answer) => setUnstampedQuestion({ answer }));
    setUnstampedQuestion(undefined);
    return share ? save({ allowUnstamped: true }) : result;
  }

  async function handlePublish(input: PublishDocumentInput) {
    setPublishError("");
    const result = await savePublication((consent) => vm.publish({ ...input, ...consent }));
    if (isTrustCenterFailure(result)) {
      if (result.message) setPublishError(result.message);
      return;
    }
    setPublishing(false);
    markSaved(result.id);
    toast.done(tc("feedback.published"));
    openPeek(result.id);
  }

  async function handleWithdraw(doc: TrustCenterDocument, source: ActionSource, frameworkStatus?: UnprovenStatus) {
    const nextFocus: FocusTarget = source === "peek" ? { kind: "peek-heading" } : { kind: "heading" };
    const result = await vm.withdraw(doc.id, frameworkStatus);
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
    toast.done(tc("feedback.withdrawn"));
    setFocusTarget(nextFocus);
  }

  /** Answers with the publication as it is saved now when it changed since `doc` was read; the dialog then stays open. */
  async function handleEditPublishedDocument(
    doc: TrustCenterDocument,
    source: ActionSource,
    input: EditPublishedDocumentInput,
  ): Promise<TrustCenterDocument | undefined> {
    setEditDocError("");
    const result = await savePublication((consent) => vm.updateDocument({
      id: doc.id,
      expectedUpdatedAt: doc.updatedAt ?? doc.publishedAt,
      publicTitle: input.publicTitle,
      publicSummary: input.publicSummary,
      access: input.access,
      validUntil: input.validUntil,
      confirmNonPublicDisclosure: input.confirmNonPublicDisclosure,
      ...consent,
    }));
    if (isTrustCenterFailure(result)) {
      if (result.saved) return result.saved;
      if (result.changed) {
        setEditDocTask(undefined);
        setEditDocError("");
        if (result.message) toast.failed(result.message);
        setFocusTarget(source === "peek" ? { kind: "peek-heading" } : { kind: "heading" });
      } else if (result.message) {
        setEditDocError(result.message);
      } else {
        stopUnlessDeferred(() => setEditDocTask(undefined));
      }
      return undefined;
    }
    setEditDocTask(undefined);
    setEditDocError("");
    markSaved(result.id);
    toast.clearFailures();
    toast.done(tc("feedback.updated"));
    setFocusTarget(source === "peek" ? { kind: "peek-menu", id: result.id } : { kind: "menu", id: result.id });
    return undefined;
  }

  async function handlePublishNewerVersion(
    doc: TrustCenterDocument,
    source: ActionSource,
    input: { version: number; validUntil?: string | null; confirmNonPublicDisclosure?: boolean },
  ) {
    setEditDocError("");
    const result = await savePublication((consent) => vm.updateDocument({
      id: doc.id,
      expectedUpdatedAt: doc.updatedAt ?? doc.publishedAt,
      version: input.version,
      validUntil: input.validUntil,
      confirmNonPublicDisclosure: input.confirmNonPublicDisclosure,
      ...consent,
    }));
    if (isTrustCenterFailure(result)) {
      if (result.changed) {
        setEditDocTask(undefined);
        setEditDocError("");
        if (result.message) toast.failed(result.message);
        setFocusTarget(source === "peek" ? { kind: "peek-heading" } : { kind: "heading" });
      } else if (result.message) {
        setEditDocError(result.message);
      } else {
        stopUnlessDeferred(() => setEditDocTask(undefined));
      }
      return;
    }
    setEditDocTask(undefined);
    setEditDocError("");
    markSaved(result.id);
    toast.clearFailures();
    toast.done(tc("feedback.version"));
    setFocusTarget(source === "peek" ? { kind: "peek-menu", id: result.id } : { kind: "menu", id: result.id });
  }

  // Each save of a form answers with the Trust Center as saved now when its settings changed since the form read them:
  // the form then stays open and shows what changed.
  async function handleSaveSettings(
    read: TrustCenterOverview,
    input: EditTrustCenterSettingsInput,
  ): Promise<TrustCenterOverview | undefined> {
    setSettingsError("");
    const result = await vm.updateSettings(read.settings, {
      title: input.title,
      summary: input.summary,
      brandAccent: input.brandAccent,
      design: input.design,
      ...(input.favicon !== undefined ? { favicon: input.favicon } : {}),
    });
    if (isTrustCenterFailure(result)) {
      if (result.overview) return result.overview;
      if (result.message) setSettingsError(result.message);
      else stopUnlessDeferred(() => setEditingSettings(false));
      return undefined;
    }
    setEditingSettings(false);
    setSettingsError("");
    toast.clearFailures();
    toast.done(tc("feedback.page"));
    setFocusTarget({ kind: "edit-settings" });
    return undefined;
  }

  async function handleAccessDecision(
    request: TrustCenterAccessRequest,
    action: AccessRequestAction,
    extra: { days?: number; reason?: string } = {},
  ) {
    const result = await requestsVm.decide({ id: request.id, action, expectedRequestedAt: request.requestedAt, ...extra });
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
    if (result.accessUrl && result.linkEmail) {
      setIssuedLink({ request: result.request, link: result.accessUrl, email: result.linkEmail });
      return;
    }
    toast.done(action === "erase-requester" ? tc("feedback.erased")
      : action === "decline" ? tc("feedback.declined") : tc("feedback.revoked"));
  }

  async function handleDeclineWaiting(task: DecliningWaiting) {
    try {
      const declined = await requestsVm.declineWaiting(task.requests.map((request) => request.id));
      setDecliningWaiting(undefined);
      toast.clearFailures();
      toast.done(tc("feedback.declinedWaiting", { count: declined, number: formatCount(declined) }));
    } catch {
      setDecliningWaiting({ ...task, error: tc("failure.decision") });
    }
  }

  async function handleSaveAccessSettings(
    read: TrustCenterOverview,
    input: EditAccessSettingsInput,
  ): Promise<TrustCenterOverview | undefined> {
    setAccessSettingsError("");
    const result = await vm.updateSettings(read.settings, {
      ndaText: input.ndaText,
      accessDays: input.accessDays,
      autoApproveDomains: input.autoApproveDomains,
      ndaExempt: input.ndaExempt,
      blockedSenders: input.blockedSenders,
    });
    if (isTrustCenterFailure(result)) {
      if (result.overview) return result.overview;
      if (result.message) setAccessSettingsError(result.message);
      else stopUnlessDeferred(() => setEditingAccess(false));
      return undefined;
    }
    setEditingAccess(false);
    toast.clearFailures();
    toast.done(tc("feedback.access"));
    return undefined;
  }

  async function handleSaveContact(
    read: TrustCenterOverview,
    input: EditContactInput,
  ): Promise<TrustCenterOverview | undefined> {
    setContactError("");
    const result = await vm.updateSettings(read.settings, {
      contactEmail: input.contactEmail,
      privacyUrl: input.privacyUrl,
      links: input.links,
    });
    if (isTrustCenterFailure(result)) {
      if (result.overview) return result.overview;
      if (result.message) setContactError(result.message);
      else stopUnlessDeferred(() => setEditingContact(false));
      return undefined;
    }
    setEditingContact(false);
    toast.clearFailures();
    toast.done(tc("feedback.contact"));
    return undefined;
  }

  /** Saves the list `change` makes of the questions saved now; answers with the failure to show, or null. */
  async function saveFaqs(
    change: (faqs: readonly TrustCenterFaq[]) => TrustCenterFaq[] | undefined,
    done: string,
  ): Promise<TrustCenterFailure | null> {
    setFaqsError("");
    const result = await vm.changeSettings((settings) => {
      const faqs = change(settings.faqs);
      return faqs && { faqs };
    });
    if (isTrustCenterFailure(result)) return result;
    toast.clearFailures();
    toast.done(done);
    return null;
  }

  async function handleSaveFaq(faq: TrustCenterFaq) {
    if (editingFaq === undefined) return;
    const failure = await saveFaqs(
      (saved) => (editingFaq === "new" ? [...saved, faq] : withItem(saved, editingFaq, faq)),
      editingFaq === "new" ? tc("feedback.added") : tc("feedback.saved"),
    );
    if (failure?.changed) {
      // What was typed stays, and saving again adds it as a new question.
      setEditingFaq("new");
      setFaqsError(tc("failure.itemGone"));
    } else if (failure?.message) setFaqsError(failure.message);
    else if (failure) stopUnlessDeferred(() => setEditingFaq(undefined));
    else setEditingFaq(undefined);
  }

  async function handleMoveFaq(listed: ListedItem<TrustCenterFaq>, by: -1 | 1) {
    const failure = await saveFaqs((saved) => withItemMoved(saved, listed, by), tc("feedback.order"));
    if (failure?.message) toast.failed(failure.message);
  }

  async function handleRemoveFaq() {
    if (removingFaq === undefined) return;
    const failure = await saveFaqs((saved) => withItem(saved, removingFaq, undefined), tc("feedback.removed"));
    if (failure?.changed) {
      setRemovingFaq(undefined);
      toast.failed(failure.message);
    } else if (failure?.message) setFaqsError(failure.message);
    else setRemovingFaq(undefined);
  }

  async function handleSaveCustomDomain(
    read: TrustCenterOverview,
    customDomain: string | null,
  ): Promise<TrustCenterOverview | undefined> {
    setDomainError("");
    const result = await vm.updateSettings(read.settings, { customDomain });
    if (isTrustCenterFailure(result)) {
      if (result.overview) return result.overview;
      if (result.message) setDomainError(result.message);
      else stopUnlessDeferred(() => setEditingDomain(false));
      return undefined;
    }
    setEditingDomain(false);
    toast.clearFailures();
    toast.done(customDomain ? tc("feedback.domain") : tc("feedback.domainRemoved"));
    return undefined;
  }

  async function handleCheckCustomDomain() {
    const result = await vm.checkCustomDomain();
    if (isTrustCenterFailure(result)) {
      if (result.message) toast.failed(result.message);
      return;
    }
    toast.clearFailures();
    toast.done(result.customDomain?.verifiedAt ? tc("feedback.verified") : tc("feedback.notFound"));
  }

  async function handleSaveFrameworks(
    read: TrustCenterOverview,
    frameworks: FrameworkSetting[],
  ): Promise<TrustCenterOverview | undefined> {
    setFrameworksError("");
    const result = await vm.updateSettings(read.settings, { frameworks });
    if (isTrustCenterFailure(result)) {
      if (result.overview) return result.overview;
      if (result.message) setFrameworksError(result.message);
      else stopUnlessDeferred(() => setEditingFrameworks(false));
      return undefined;
    }
    setEditingFrameworks(false);
    toast.clearFailures();
    toast.done(tc("feedback.framework"));
    return undefined;
  }

  function openReadyStep(step: ReadyStep) {
    toast.clearFailures();
    if (step === "document") {
      onNavigateSearch(trustCenterSearch({ section: "documents" }));
    } else if (step === "heading") {
      const suggested = access.workspaceName ? `${access.workspaceName} ${STARTING_HEADING}` : undefined;
      openSettings(suggested && [...suggested].length <= TRUST_CENTER_TITLE_MAX_CHARS ? suggested : undefined);
    } else if (step === "summary") {
      openSettings();
    } else {
      setContactError("");
      setEditingContact(true);
    }
  }

  async function handleFrameworks(enabled: boolean) {
    const result = await vm.changeSettings(() => ({ frameworksEnabled: enabled }));
    if (isTrustCenterFailure(result)) {
      if (result.message) toast.failed(result.message, { retry: () => void handleFrameworks(enabled) });
      return;
    }
    toast.clearFailures();
    toast.done(enabled ? tc("feedback.frameworksOn") : tc("feedback.frameworksOff"));
  }

  /** Shows or leaves out one section of the public page; what the section holds is kept either way. */
  async function handleSection(section: PublicSection, shown: boolean) {
    const result = await vm.changeSettings((settings) => {
      const hidden = settings.hiddenSections.filter((item) => item !== section);
      return { hiddenSections: shown ? hidden : [...hidden, section] };
    });
    if (isTrustCenterFailure(result)) {
      if (result.message) toast.failed(result.message, { retry: () => void handleSection(section, shown) });
      return;
    }
    toast.clearFailures();
    toast.done(tc("feedback.page"));
  }

  async function handleTurnOnSubprocessors() {
    const result = await vm.changeSettings(() => ({ subprocessorsEnabled: true }));
    if (isTrustCenterFailure(result)) {
      if (result.message) {
        toast.failed(result.message, { retry: () => void handleTurnOnSubprocessors() });
      }
      return;
    }
    toast.clearFailures();
    toast.done(tc("feedback.vendorsOn"));
  }

  async function handleTurnOffSubprocessors() {
    const result = await vm.changeSettings(() => ({ subprocessorsEnabled: false }));
    if (isTrustCenterFailure(result)) {
      if (result.message) setTask({ kind: "turn_off_subprocessors", error: result.message });
      return;
    }
    setTask(undefined);
    toast.done(tc("feedback.vendorsOff"));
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
    return <PageSkeleton kind="register" label={tc("loading")} />;
  }

  if (!vm.overview) {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          headingLevel={2}
          title={tc("loadFailed")}
          description={tc("loadHint")}
          onRetry={vm.retry}
        />
      </Page>
    );
  }

  const { overview } = vm;
  const accessDays = overview.settings.accessDays ?? 30;
  // Saved before public mail services were refused: they keep working, and the page says what that means.
  const publicDomains = overview.settings.autoApproveDomains.filter((domain) => PUBLIC_MAIL_DOMAINS.has(domain));
  const customDomain = overview.settings.customDomain ?? null;
  const fullPublicUrl = overview.settings.publicUrl;
  const entriesPath = "/api/public/trust-center/" + encodeURIComponent(access.workspaceId) + "/entries";
  const embed = '<script defer src="' + new URL(fullPublicUrl).origin + '/trust-entries.js" data-entries="' + entriesPath + '"></script>';
  const publicSummary = overview.settings.summary?.trim() || null;
  const filteredDocuments = overview.documents.filter((doc) =>
    (route.status === "all" || doc.status === route.status) && list.matches(doc.publicTitle, doc.fileName));
  const faqsFull = overview.settings.faqs.length >= TRUST_CENTER_FAQ_MAX;
  const faqs = overview.settings.faqs.map((faq, index) => ({ faq, index }))
    .filter(({ faq }) => list.matches(faq.question, faq.answer));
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

  const canManageIntake = meets(access, "workspace_administration:workspace");

  async function changePublication(key: "publicVisible" | "indexingEnabled" | "privacyRequestsEnabled" | "questionnaireUploadsEnabled", enabled: boolean) {
    const result = await vm.changeSettings(() => ({ [key]: enabled }));
    if (isTrustCenterFailure(result)) {
      if (result.message) toast.failed(result.message);
      return;
    }
    if (key === "questionnaireUploadsEnabled") {
      toast.done(enabled ? t("uploadsEnabled") : t("uploadsDisabled"));
      return;
    }
    if (key === "privacyRequestsEnabled") {
      toast.done(enabled ? t("privacyEnabled") : t("privacyDisabled"));
      return;
    }
    toast.done(key === "publicVisible"
      ? enabled ? tc("feedback.visible") : tc("feedback.hidden")
      : enabled ? tc("feedback.indexingOn") : tc("feedback.indexingOff"));
  }

  const accessRequests = (
    <AccessRequestsSection
      requests={requestsVm.requests}
      status={requestsVm.status}
      refreshFailed={requestsVm.refreshFailed}
      loadedAt={requestsVm.loadedAt}
      hasOnRequestDocuments={overview.documents.some((doc) => doc.status === "published" && doc.access === "on_request")}
      emailAvailable={overview.emailAvailable}
      busy={requestsVm.isDeciding}
      onRetry={requestsVm.retry}
      onApprove={(request) => { toast.clearFailures(); setAccessTask({ kind: "approve", request }); }}
      onDecline={(request) => { toast.clearFailures(); setDeclineReason(""); setAccessTask({ kind: "decline", request }); }}
      onNewLink={(request) => void handleAccessDecision(request, "link")}
      onRevoke={(request) => { toast.clearFailures(); setAccessTask({ kind: "revoke", request }); }}
      onErase={(request) => { toast.clearFailures(); setAccessTask({ kind: "erase-requester", request }); }}
      onDeclineWaiting={(waiting, searching) => { toast.clearFailures(); setDecliningWaiting({ requests: waiting, searching }); }}
    />
  );

  const tabs = (
    <AreaNav
      label={t("sections")}
      currentId={route.section}
      items={sections.map(({ id, label }) => ({
        id, label: tc(label), href: trustCenterHref({ section: id }),
        endContent: id === "access" && overview.pendingRequestCount > 0 ? formatCount(overview.pendingRequestCount) : undefined,
      }))}
    />
  );
  const notice = vm.status === "error" ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      title={t("overviewFailed")}
      description={vm.loadedAt ? undefined : t("overviewStale")}
      loadedAt={vm.loadedAt || undefined}
      onRetry={vm.retry}
    />
  ) : undefined;

  if (route.section === "policies") {
    return <PoliciesPage access={access} settings={overview.settings} tabs={tabs} notice={notice} />;
  }

  if (route.section === "updates") {
    return <UpdatesPage access={access} settings={overview.settings} tabs={tabs} notice={notice} />;
  }

  return (
    <Page
      type="register"
      tabs={tabs}
      primaryAction={route.section === "documents" && overview.documentStorageAvailable ? (
        <Button
          id={PUBLISH_DOCUMENT_BUTTON_ID}
          data-create-action="true"
          label={tc("publish.action")}
          variant="primary"
          onClick={openPublish}
        />
      ) : route.section === "overview" && !overview.settings.publicVisible ? (
        // A new Trust Center starts closed, so opening it is what this page is for.
        <Button
          label={tc("ready.publish")}
          variant="primary"
          isDisabled={vm.isUpdatingSettings}
          onClick={() => void changePublication("publicVisible", true)}
        />
      ) : undefined}
      secondaryActions={overview.settings.publicVisible && (route.section === "overview" || route.section === "branding") ? (
        <Button
          label={t("viewPublic")}
          aria-label={t("openPublicTab")}
          variant="secondary"
          href={overview.settings.publicUrl}
          target="_blank"
          rel="noopener noreferrer"
          endContent={<Icon icon="externalLink" size="sm" />}
        />
      ) : undefined}
      notice={notice}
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
            publicVisible={overview.settings.publicVisible}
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
                onSubmit={(read, input) => handleEditPublishedDocument(read, activeTask.source, input)}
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

          <OverlayPresence value={editingSettings ? overview : null}>
            {(opened) => (
              <EditTrustCenterSettingsDialog
                overview={opened}
                suggestedTitle={suggestedTitle}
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
                onSubmit={handleSaveSettings}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={accessTask?.kind === "approve" ? accessTask : null}>
            {(activeTask) => (
              <ApproveAccessDialog
                request={activeTask.request}
                defaultDays={overview.settings.accessDays ?? 30}
                ndaSet={Boolean(overview.settings.ndaText) && !onSkipList(activeTask.request.requesterEmail ?? "", overview.settings.ndaExempt)}
                emailAvailable={overview.emailAvailable}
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
                cancelLabel={tc("cancel")}
                title={tc("confirm.decline", { name: requesterLabel(activeTask.request) })}
                consequence={tc("confirm.declineHint")}
                reasonLabel={tc("confirm.note")}
                reasonValue={declineReason}
                onReasonChange={setDeclineReason}
                isReasonOptional
                actionLabel={activeTask.error ? tc("retry") : tc("confirm.declineAction")}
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

          <OverlayPresence value={decliningWaiting ?? null}>
            {(task) => (
              <ConfirmDialog
                cancelLabel={tc("cancel")}
                isOpen
                onClose={() => { if (!requestsVm.isDeciding) setDecliningWaiting(undefined); }}
                title={tc("confirm.declineWaiting", { count: task.requests.length, number: formatCount(task.requests.length) })}
                error={task.error}
                description={tc(task.searching ? "confirm.declineMatchingHint" : "confirm.declineWaitingHint")}
                items={task.requests.map((request) =>
                  [request.requesterName ?? tc("requests.erased"), request.organisation, request.requesterEmail].filter(Boolean).join(", "))}
                actionLabel={task.error ? tc("retry") : tc("confirm.declineWaitingAction")}
                actionVariant="destructive"
                isBusy={requestsVm.isDeciding}
                onConfirm={() => void handleDeclineWaiting(task)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={accessTask?.kind === "revoke" ? accessTask : null}>
            {(activeTask) => (
              <ConfirmDialog
                cancelLabel={tc("cancel")}
                isOpen
                onClose={() => { if (!requestsVm.isDeciding) setAccessTask(undefined); }}
                title={tc("confirm.revoke", { name: requesterLabel(activeTask.request) })}
                error={activeTask.error}
                description={tc("confirm.revokeHint")}
                actionLabel={activeTask.error ? tc("retry") : tc("requests.revoke")}
                isBusy={requestsVm.isDeciding}
                onConfirm={() => void handleAccessDecision(activeTask.request, "revoke")}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={accessTask?.kind === "erase-requester" ? accessTask : null}>
            {(activeTask) => (
              <ConfirmDialog
                cancelLabel={tc("cancel")}
                isOpen
                onClose={() => { if (!requestsVm.isDeciding) setAccessTask(undefined); }}
                title={tc("confirm.erase", { name: requesterLabel(activeTask.request) })}
                error={activeTask.error}
                description={tc("confirm.eraseHint")}
                actionLabel={activeTask.error ? tc("retry") : tc("requests.erase")}
                actionVariant="destructive"
                isBusy={requestsVm.isDeciding}
                onConfirm={() => void handleAccessDecision(activeTask.request, "erase-requester")}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={issuedLink ?? null}>
            {(issued) => (
              <AccessLinkDialog
                request={issued.request}
                link={issued.link}
                email={issued.email}
                trustCenterTitle={overview.settings.title}
                onClose={() => setIssuedLink(undefined)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={editingAccess ? overview : null}>
            {(opened) => (
              <EditAccessSettingsDialog
                overview={opened}
                emailAvailable={overview.emailAvailable}
                busy={vm.isUpdatingSettings}
                error={accessSettingsError}
                onClose={() => {
                  if (!vm.isUpdatingSettings) {
                    setEditingAccess(false);
                    setAccessSettingsError("");
                  }
                }}
                onSubmit={handleSaveAccessSettings}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={editingFaq ?? null}>
            {(edited) => (
              <EditFaqDialog
                faq={edited === "new" ? null : edited.item}
                busy={vm.isUpdatingSettings}
                error={faqsError}
                onClose={() => {
                  if (!vm.isUpdatingSettings) {
                    setEditingFaq(undefined);
                    setFaqsError("");
                  }
                }}
                onSubmit={(faq) => void handleSaveFaq(faq)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={removingFaq?.item ?? null}>
            {(faq) => (
              <ConfirmDialog
                cancelLabel={tc("cancel")}
                isOpen
                onClose={() => { if (!vm.isUpdatingSettings) { setRemovingFaq(undefined); setFaqsError(""); } }}
                title={tc("confirm.remove")}
                description={tc("confirm.removeHint", { question: faq.question })}
                error={faqsError || undefined}
                actionLabel={faqsError ? tc("retry") : tc("confirm.removeAction")}
                actionVariant="destructive"
                isBusy={vm.isUpdatingSettings}
                onConfirm={() => void handleRemoveFaq()}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={editingDomain ? overview : null}>
            {(opened) => (
              <EditCustomDomainDialog
                overview={opened}
                busy={vm.isUpdatingSettings}
                error={domainError}
                onClose={() => {
                  if (!vm.isUpdatingSettings) {
                    setEditingDomain(false);
                    setDomainError("");
                  }
                }}
                onSubmit={handleSaveCustomDomain}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={editingContact ? overview : null}>
            {(opened) => (
              <EditContactDialog
                overview={opened}
                busy={vm.isUpdatingSettings}
                error={contactError}
                onClose={() => {
                  if (!vm.isUpdatingSettings) {
                    setEditingContact(false);
                    setContactError("");
                  }
                }}
                onSubmit={handleSaveContact}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={editingFrameworks ? overview : null}>
            {(opened) => (
              <EditFrameworksDialog
                overview={opened}
                documents={overview.documents}
                busy={vm.isUpdatingSettings}
                error={frameworksError}
                onClose={() => {
                  if (!vm.isUpdatingSettings) {
                    setEditingFrameworks(false);
                    setFrameworksError("");
                  }
                }}
                onSubmit={handleSaveFrameworks}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={unstampedQuestion ?? null}>
            {(question) => (
              <ConfirmDialog
                cancelLabel={tc("cancel")}
                isOpen
                onClose={() => question.answer(false)}
                title={tc("publish.unstamped.confirm")}
                description={tc("publish.unstamped.description")}
                actionLabel={tc("publish.unstamped.action")}
                actionVariant="primary"
                onConfirm={() => question.answer(true)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={task?.kind === "withdraw" ? task : null}>
            {(activeTask) => (
              <WithdrawDocumentDialog
                document={activeTask.document}
                frameworks={overview.frameworks ?? []}
                error={activeTask.error}
                isBusy={vm.isWithdrawing}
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
                onWithdraw={(frameworkStatus) =>
                  void handleWithdraw(activeTask.document, activeTask.source, frameworkStatus)}
              />
            )}
          </OverlayPresence>

          <OverlayPresence value={task?.kind === "turn_off_subprocessors" ? task : null}>
            {(activeTask) => (
              <ConfirmDialog
                cancelLabel={tc("cancel")}
                isOpen
                onClose={() => {
                  if (!vm.isUpdatingSettings) setTask(undefined);
                }}
                title={tc("confirm.vendors")}
                error={activeTask.error}
                description={overview.subprocessors.length > 0
                  ? tc("confirm.vendorsHint")
                  : tc("confirm.vendorsEmpty")}
                actionLabel={activeTask.error ? tc("retry") : tc("confirm.disable")}
                actionVariant={overview.subprocessors.length > 0 ? "destructive" : "primary"}
                isBusy={vm.isUpdatingSettings}
                onConfirm={() => void handleTurnOffSubprocessors()}
              />
            )}
          </OverlayPresence>
        </>
      )}
    >
      {route.section === "overview" && (
        <>
          <ReadyToPublishSection
            overview={overview}
            busy={vm.isUpdatingSettings}
            onOpen={openReadyStep}
          />

          <Region title={tc("visibility.title")}>
            <ToggleRows aria-label={tc("visibility.title")}>
              <ToggleRow isDescriptionShown
                title={tc("visibility.public")}
                description={tc("visibility.hidden")}
                checked={overview.settings.publicVisible}
                disabled={vm.isUpdatingSettings}
                onChange={(next) => void changePublication("publicVisible", next)}
              />
              {overview.settings.publicVisible && (
                <SettingRow
                  label={tc("page.title")}
                  value={(
                    <CopyInline
                      value={fullPublicUrl}
                      label={tc("page.link")}
                      announce={tc("feedback.copied")}
                      onCopyFailed={() => toast.failed(tc("feedback.failed"))}
                    >
                      <TextLink href={fullPublicUrl} target="_blank" rel="noopener noreferrer">
                        <BreakAtSeparators value={fullPublicUrl} />
                      </TextLink>
                    </CopyInline>
                  )}
                />
              )}
              <ToggleRow
                title={tc("visibility.index")}
                description={tc("visibility.indexHint")}
                checked={overview.settings.indexingEnabled}
                disabled={vm.isUpdatingSettings}
                onChange={(next) => void changePublication("indexingEnabled", next)}
              />
              {overview.settings.publicVisible && (
                <SettingRow label={tc("embed.title")} labelTooltip={tc("embed.hint")} value={(
                  <InlineRow>
                    <TextLink href={entriesPath} target="_blank" rel="noopener noreferrer">{tc("embed.json")}</TextLink>
                    <Button variant="secondary" label={clipboard.isCopied ? tc("embed.copied") : tc("embed.code")}
                      onClick={() => void clipboard.copy(embed).then((ok) => { if (!ok) toast.failed(tc("feedback.failed")); })} />
                  </InlineRow>
                )} />
              )}
            </ToggleRows>
          </Region>

          <Region title={tc("visibility.sectionsTitle")}>
            <ToggleRows aria-label={tc("visibility.sectionsTitle")}>
              <ToggleRow
                title={tc("visibility.frameworks")}
                description={tc("visibility.frameworksHint")}
                checked={overview.settings.frameworksEnabled}
                disabled={vm.isUpdatingSettings}
                onChange={(next) => void handleFrameworks(next)}
              />
              {PUBLIC_SECTION_ROWS.map((section) => (
                <ToggleRow
                  key={section}
                  title={tc(`visibility.sections.${section}`)}
                  description={tc("visibility.sectionHint")}
                  checked={!overview.settings.hiddenSections.includes(section)}
                  disabled={vm.isUpdatingSettings}
                  onChange={(next) => void handleSection(section, next)}
                />
              ))}
            </ToggleRows>
          </Region>

          <Region title={tc("visibility.intakeTitle")}>
            <ToggleRows aria-label={tc("visibility.intakeTitle")}>
              <ToggleRow
                isDescriptionShown
                title={t("privacyRequests")}
                description={canManageIntake ? t("privacyDescription") : t("privacyAdminOnly")}
                checked={overview.settings.privacyRequestsEnabled}
                disabled={!canManageIntake || vm.isUpdatingSettings}
                onChange={(next) => void changePublication("privacyRequestsEnabled", next)}
              />
              <ToggleRow
                isDescriptionShown
                title={t("uploads")}
                description={canManageIntake ? t("uploadsHint") : t("uploadsAdmin")}
                checked={overview.settings.questionnaireUploadsEnabled}
                disabled={!canManageIntake || vm.isUpdatingSettings}
                onChange={(next) => void changePublication("questionnaireUploadsEnabled", next)}
              />
            </ToggleRows>
          </Region>

          <FrameworksSection
            enabled={overview.settings.frameworksEnabled ?? false}
            frameworks={overview.frameworks ?? []}
            documents={overview.documents}
            busy={vm.isUpdatingSettings}
            onEdit={() => {
              toast.clearFailures();
              setFrameworksError("");
              setEditingFrameworks(true);
            }}
          />
        </>
      )}

      {route.section === "documents" && (
        <PublishedDocumentsSection
          access={access}
          documentStorageAvailable={overview.documentStorageAvailable}
          hasDocuments={overview.documents.length > 0}
          filtered={filteredDocuments}
          search={list}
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
      )}

      {route.section === "subprocessors" && (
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
      )}

      {route.section === "access" && (
        <>
          {accessRequests}

          <Region
            title={tc("access.title")}
            actions={(
              <Button
                id={EDIT_ACCESS_SETTINGS_BUTTON_ID}
                label={tc("edit")}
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
              <MetadataListItem label={tc("access.nda")}>
                {overview.settings.ndaText ? (
                  <Text>{tc("access.termsVersion", { version: overview.settings.ndaVersion === null ? "" : formatCount(overview.settings.ndaVersion) })}</Text>
                ) : (
                  <Text color="secondary">{tc("access.unset")}</Text>
                )}
              </MetadataListItem>
              <MetadataListItem label={tc("access.links")}>
                <Text>{tc("access.defaultDays", { count: accessDays, number: formatCount(accessDays) })}</Text>
              </MetadataListItem>
              <MetadataListItem label={tc("access.auto")}>
                {overview.settings.autoApproveDomains.length > 0 ? (
                  <ItemLines
                    lead={<Text><bdi>{overview.settings.autoApproveDomains.join(", ")}</bdi></Text>}
                    supporting={overview.emailAvailable ? undefined : tc("access.wait")}
                  />
                ) : (
                  <Text color="secondary">{tc("access.all")}</Text>
                )}
              </MetadataListItem>
              <MetadataListItem label={tc("access.blocked")}>
                {overview.settings.blockedSenders.length > 0 ? (
                  <Text><bdi>{overview.settings.blockedSenders.join(", ")}</bdi></Text>
                ) : (
                  <Text color="secondary">{tc("access.noneBlocked")}</Text>
                )}
              </MetadataListItem>
              {overview.settings.ndaText && <MetadataListItem label={tc("access.skip")}>
                {overview.settings.ndaExempt.length > 0 ? (
                  <Text>
                    {overview.settings.ndaExempt.length === 1
                      ? <bdi>{overview.settings.ndaExempt[0]}</bdi>
                      : tc("access.exemptions", { count: overview.settings.ndaExempt.length, number: formatCount(overview.settings.ndaExempt.length) })}
                  </Text>
                ) : (
                  <Text color="secondary">{tc("access.everyone")}</Text>
                )}
              </MetadataListItem>}
            </Facts>
            {publicDomains.length > 0 && (
              <Notice status="warning" title={tc("access.publicApproved", { domains: publicDomains.join(", ") })} />
            )}
          </Region>
        </>
      )}

      {route.section === "branding" && (
        <>
          <Region
            title={tc("page.title")}
            actions={(
              <Button
                id={EDIT_TRUST_CENTER_SETTINGS_BUTTON_ID}
                label={tc("edit")}
                variant="secondary"
                isDisabled={vm.isUpdatingSettings}
                onClick={() => openSettings()}
              />
            )}
          >
            <Facts placement={narrow ? "stack" : "page"}>
              <MetadataListItem label={tc("page.titleLabel")}>
                <WrittenText><bdi>{overview.settings.title}</bdi></WrittenText>
              </MetadataListItem>
              <MetadataListItem label={tc("page.summary")}>
                {publicSummary ? (
                  <ProseMeasure>
                    <WrittenText>{publicSummary}</WrittenText>
                  </ProseMeasure>
                ) : (
                  <Text color="secondary">{tc("page.empty")}</Text>
                )}
              </MetadataListItem>
              <MetadataListItem label={tc("page.look")}>
                <InlineFacts tone="body">
                  <InlineFact>{tc(pageDesignLabels[overview.settings.design])}</InlineFact>
                  <InlineFact>
                    {overview.settings.brandAccent ? (
                      <InlineRow>
                        <AccentSwatch color={publicAccentSwatch(overview.settings.brandAccent) ?? "currentColor"} />
                        {tc(brandAccentLabels[overview.settings.brandAccent])}
                      </InlineRow>
                    ) : tc("accent.neutral")}
                  </InlineFact>
                  <InlineFact>
                    {overview.settings.faviconUrl
                      ? <FaviconPreview src={overview.settings.faviconUrl} alt={tc("page.icon")} />
                      : tc("page.default")}
                  </InlineFact>
                </InlineFacts>
              </MetadataListItem>
            </Facts>
          </Region>

          <Region
            title={tc("contact.title")}
            actions={(
              <Button
                id={EDIT_CONTACT_BUTTON_ID}
                label={tc("edit")}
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
              <MetadataListItem label={tc("contact.email")}>
                {overview.settings.contactEmail
                  ? <Text><bdi>{overview.settings.contactEmail}</bdi></Text>
                  : <Text color="secondary">{tc("contact.none")}</Text>}
              </MetadataListItem>
              <MetadataListItem label={tc("contact.privacy")}>
                {overview.settings.privacyUrl ? (
                  <Link href={overview.settings.privacyUrl} target="_blank" rel="noopener noreferrer">
                    <BreakAtSeparators value={overview.settings.privacyUrl} />
                  </Link>
                ) : <Text color="secondary">{tc("contact.noPrivacy")}</Text>}
              </MetadataListItem>
              <MetadataListItem label={tc("contact.links")}>
                {overview.settings.links.length > 0 ? (
                  <InlineFacts tone="body" aria-label={tc("contact.public")}>
                    {overview.settings.links.map((link, index) => (
                      <Link key={`${index}:${link.url}`} href={link.url} target="_blank" rel="noopener noreferrer">
                        <bdi>{link.label}</bdi>
                      </Link>
                    ))}
                  </InlineFacts>
                ) : <Text color="secondary">{tc("contact.empty")}</Text>}
              </MetadataListItem>
            </Facts>
          </Region>

          <Region
            title={tc("domain.title")}
            actions={(
              <Button
                id={EDIT_CUSTOM_DOMAIN_BUTTON_ID}
                label={customDomain ? tc("edit") : tc("domain.create")}
                variant="secondary"
                isDisabled={vm.isUpdatingSettings || vm.isCheckingDomain}
                onClick={() => {
                  toast.clearFailures();
                  setDomainError("");
                  setEditingDomain(true);
                }}
              />
            )}
          >
            {customDomain ? (
              <DividerRows as="ul" aria-label={tc("domain.title")}>
                <InlineRow>
                  <Text weight="semibold">
                    {customDomain.serving
                      ? (
                        <Link href={`https://${customDomain.domain}/`} target="_blank" rel="noopener noreferrer">
                          <BreakAtSeparators value={customDomain.domain} />
                        </Link>
                      )
                      : <BreakAtSeparators value={customDomain.domain} />}
                  </Text>
                  <CustomDomainStatus customDomain={customDomain} />
                </InlineRow>
                <Collapsible
                  key={domainRecordsNeeded(customDomain) ? "needed" : "published"}
                  defaultIsOpen={domainRecordsNeeded(customDomain)}
                  trigger={<Text>{tc("domain.dns")}</Text>}
                >
                  <Facts placement="page">
                    <MetadataListItem label={tc("domain.txt")}>
                      <ItemLines
                        lead={<Identifier value={customDomain.verificationName} label={tc("domain.txtName")} />}
                        body={<Identifier value={customDomain.verificationValue} label={tc("domain.txtValue")} />}
                      />
                    </MetadataListItem>
                    <MetadataListItem label={tc("domain.record", { kind: aliasRecordKind(customDomain.aliasTarget) })}>
                      <ItemLines
                        lead={<Identifier value={customDomain.domain} label={tc("domain.recordName", { kind: aliasRecordKind(customDomain.aliasTarget) })} />}
                        body={<Identifier value={customDomain.aliasTarget} label={tc("domain.recordValue", { kind: aliasRecordKind(customDomain.aliasTarget) })} isWhole />}
                      />
                    </MetadataListItem>
                  </Facts>
                  <Actions>
                    <Button
                      label={tc("domain.check")}
                      variant="secondary"
                      isLoading={vm.isCheckingDomain}
                      isDisabled={vm.isUpdatingSettings || vm.isCheckingDomain}
                      onClick={() => void handleCheckCustomDomain()}
                    />
                  </Actions>
                </Collapsible>
              </DividerRows>
            ) : <Text color="secondary">{tc("domain.none")}</Text>}
          </Region>

          <CommitmentsRegion
            commitments={overview.settings.commitments}
            busy={vm.isUpdatingSettings}
            onSave={async (change, done) => {
              toast.clearFailures();
              const result = await vm.changeSettings((settings) => {
                const commitments = change(settings.commitments);
                return commitments && { commitments };
              });
              if (isTrustCenterFailure(result)) return result;
              toast.done(done);
              return null;
            }}
          />

          <Region
            title={tc("faq.title")}
            actions={(
              <Button
                id={EDIT_FAQS_BUTTON_ID}
                label={tc("faq.add")}
                variant="secondary"
                isDisabled={vm.isUpdatingSettings || faqsFull}
                tooltip={faqsFull ? tc("faq.full", { max: formatCount(TRUST_CENTER_FAQ_MAX) }) : undefined}
                onClick={() => {
                  toast.clearFailures();
                  setFaqsError("");
                  setEditingFaq("new");
                }}
              />
            )}
          >
            {(overview.settings.faqs.length > 0 || list.q) && <FilterBar committedSearch={list.q}>{list.input}</FilterBar>}
            {overview.settings.faqs.length > 0 && !faqs.length ? (
              <EmptyState variant="no-results" />
            ) : faqs.length > 0 ? (
              <Rows aria-label={tc("faq.public")}>
                {faqs.map(({ faq, index }) => (
                  <ListRow
                    key={`${index}:${faq.question}`}
                    title={<bdi>{faq.question}</bdi>}
                    body={<Text color="secondary" maxLines={PREVIEW_LINES}><bdi>{faq.answer}</bdi></Text>}
                    onActivate={() => { setFaqsError(""); setEditingFaq({ item: faq, at: index }); }}
                    activateLabel={tc("faq.editQuestion", { question: faq.question })}
                    menu={(
                      <MoreMenu
                        alignment="end"
                        label={tc("faq.actions", { question: faq.question })}
                        items={[
                          { label: tc("edit"), onClick: () => { setFaqsError(""); setEditingFaq({ item: faq, at: index }); } },
                          ...(index > 0 ? [{ label: tc("faq.up"), onClick: () => void handleMoveFaq({ item: faq, at: index }, -1) }] : []),
                          ...(index < overview.settings.faqs.length - 1 ? [{ label: tc("faq.down"), onClick: () => void handleMoveFaq({ item: faq, at: index }, 1) }] : []),
                          { label: tc("remove"), variant: "destructive" as const, onClick: () => { setFaqsError(""); setRemovingFaq({ item: faq, at: index }); } },
                        ]}
                      />
                    )}
                  />
                ))}
              </Rows>
            ) : <EmptyState variant="first-use" hint={tc("faq.emptyHint")}>{tc("faq.empty")}</EmptyState>}
          </Region>
        </>
      )}
    </Page>
  );
}
