import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { isConnectorProvider, type SelfReportedSource, type WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { RIGHT_TYPE_LABELS } from "../data-subject-requests/format";
import { dsrDetailHref } from "../data-subject-requests/route";
import type { DsrRightType } from "../data-subject-requests/types";
import { classificationLabels, type Classification } from "../evidence-documents/transport";
import { nonconformityHref } from "../internal-audits/route";
import { evidenceHref } from "../overview-workflow/workflowState";
import { workspaceHref } from "../routes/paths";
import { scopedControlHref } from "../scoped-control-evidence/transport";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { vendorHref } from "../vendors/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineRow, MachineText, PageFailure, Rows, TightStack } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { Mark } from "../ui/marks/Mark";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { DueText } from "../ui/status/DueText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { WrittenText } from "../ui/WrittenText";
import { views } from "../workspace-nav";
import { lacksViewCapability, meets, reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";
import { NotRelevantDialog } from "../my-work/NotRelevantDialog";
import { CloseDecisionDialog } from "./CloseDecisionDialog";
import { FixDocumentFact, TaskActor } from "./RemediationFacts";
import { RemediationHistoryList } from "./RemediationHistoryList";
import {
  closeRemediationTask,
  closesByFixDocument,
  isRetrospectiveConnectorTask,
  readRemediationTask,
  recordRemediationFix,
  sendBackRemediationFix,
  verifyRemediationFix,
  type DataSubjectRequestSource,
  type RemediationTaskRecord,
  type VendorSource,
} from "./remediationTransport";
import { SendBackFixDialog } from "./SendBackFixDialog";
import { TextLink } from "../ui/layout/TextLink";

type Loaded = { kind: "loading" | "error" | "unavailable" } | { kind: "ready"; task: RemediationTaskRecord };

const SELF_REPORTED_COVERAGE: Record<SelfReportedSource["coverage"], Coverage> = {
  complete: "covered",
  incomplete: "partial",
  not_stated: "not_assessed",
};

function providerLabel(provider: string): string {
  return isConnectorProvider(provider) ? providerDisplay[provider].label : provider;
}

const PROVIDER_VIEWS: Partial<Record<string, WorkspaceView>> = {
  github: "github",
  google_workspace: "google-workspace",
  google_cloud: "google-cloud",
  slack: "slack",
  email_domain: "email-domains",
  azure: "azure",
  aws: "aws",
  entra: "entra",
  okta: "okta",
  rippling: "rippling",
  jumpcloud: "jumpcloud",
  supabase: "supabase",
  vercel: "vercel",
  cloudflare: "cloudflare",
  netlify: "netlify",
  heroku: "heroku",
  render: "render",
  digitalocean: "digitalocean",
  mongodb_atlas: "mongodb-atlas",
  intune: "intune",
  jamf_pro: "jamf-pro",
  kandji: "kandji",
  azure_devops: "azure-devops",
  bitbucket: "bitbucket",
  gitlab: "gitlab",
  crowdstrike_falcon: "crowdstrike-falcon",
  microsoft_defender_endpoint: "microsoft-defender-endpoint",
  datadog: "datadog",
  knowbe4: "knowbe4",
  onepassword: "onepassword",
  pagerduty: "pagerduty",
  bamboohr: "bamboohr",
  deel: "deel",
  jira: "jira",
  linear: "linear",
  snyk: "snyk",
  people_joins: "people-joins",
};

function providerHref(provider: string | null | undefined, access: WorkspaceAccess): string | undefined {
  if (!provider) return undefined;
  const view = PROVIDER_VIEWS[provider];
  if (!view || isRoleRestricted(access, view)) return undefined;
  return view === "github" ? workspaceHref("github") : views[view].href;
}

/**
 * Where the task's check came from: a pushed self-reported custom rule (source token, rule, and
 * coverage) or a recorded connector provider with its mark. Tasks with neither omit any connector label.
 */
function TaskSourceFacts({ provider, selfReported, access }: {
  provider: string | null | undefined;
  selfReported: SelfReportedSource | undefined;
  access: WorkspaceAccess;
}) {
  if (selfReported) {
    const ruleLink = !isRoleRestricted(access, "tests")
      ? workspaceHref("tests", { custom: selfReported.ruleId })
      : undefined;
    return (
      <>
        <MetadataListItem label="Source">
          <Text>Self-reported through the API token <bdi>{selfReported.tokenName}</bdi></Text>
        </MetadataListItem>
        <MetadataListItem label="Rule">
          <TightStack>
            {ruleLink ? (
              <Link href={ruleLink} color="inherit">{selfReported.ruleTitle}</Link>
            ) : (
              <Text>{selfReported.ruleTitle}</Text>
            )}
            <MachineText type="supporting" color="secondary">
              <BreakAtSeparators value={selfReported.ruleId} />
            </MachineText>
          </TightStack>
        </MetadataListItem>
        <MetadataListItem label="Coverage">
          <CoverageText
            coverage={SELF_REPORTED_COVERAGE[selfReported.coverage]}
            detail={selfReported.coverageReason || undefined}
          />
        </MetadataListItem>
      </>
    );
  }
  if (provider) {
    return (
      <MetadataListItem label="Source">
        <Mark kind="connector" id={provider}>
          <Text>{providerLabel(provider)}</Text>
        </Mark>
      </MetadataListItem>
    );
  }
  return null;
}

function drawerSubtitle(task: Pick<RemediationTaskRecord, "sourceKind">): string {
  switch (task.sourceKind) {
    case "external_finding":
      return "External finding remediation";
    case "vendor_finding":
      return "Vendor finding remediation";
    case "data_subject_request":
      return "Data subject request remediation";
    case "nonconformity":
      return "Nonconformity remediation";
    case "control_review":
      return "Control review remediation";
    default:
      return "Remediation task";
  }
}

/** How a task closes, for a member who is not taking its next step here. */
function closureHint(task: RemediationTaskRecord): string | undefined {
  if (task.status === "fixed") return "Program management verifies the fix.";
  if (task.status !== "open") return undefined;
  if (task.sourceKind === "vendor_finding") {
    return "Closes when its assignee records a fix document and program management verifies it, or by decision on the vendor record.";
  }
  if (task.sourceKind === "data_subject_request") {
    return "Closes when its assignee records a fix document and program management verifies it, or by decision on the data subject request.";
  }
  if (isRetrospectiveConnectorTask(task)) {
    return "Closes with a verified fix document, a recorded decision with a note, or a later passing capture of this pull request.";
  }
  if (closesByFixDocument(task)) return "Closes with a fix document its assignee records.";
  if (task.sourceKind === "nonconformity") {
    return "Closes when an independent effectiveness review confirms the corrective action.";
  }
  if (task.sourceKind === "control_review") return "Closes with a decision and a note.";
  return "Closes when a later run of the check passes.";
}

/**
 * What the task's check found: its result, what it requires, and what it observed, with a link to
 * the full check for a member who may open it.
 */
/**
 * One titled card of the task drawer. The read-only task is a peek, so the card is a `PeekBlock`; a task that takes a
 * step is a form, so the card is a `FormSection`, and a card with an action keeps its heading and the action on one row.
 */
function TaskBlock({ inForm, title, headingId, action, children }: {
  inForm: boolean;
  title: string;
  headingId: string;
  action?: ReactNode;
  children?: ReactNode;
}) {
  if (!inForm) return <PeekBlock title={title} actions={action || undefined}>{children}</PeekBlock>;
  if (!action) return <FormSection title={title}>{children}</FormSection>;
  return (
    <FormSection>
      <ContentStack as="section" aria-labelledby={headingId}>
        <InlineRow justify="between">
          <Heading level={3} id={headingId}>{title}</Heading>
          {action}
        </InlineRow>
        {children}
      </ContentStack>
    </FormSection>
  );
}

function TaskCheck({
  check,
  href,
  inForm,
}: {
  check: NonNullable<RemediationTaskRecord["checkDetail"]>;
  href?: string;
  inForm: boolean;
}) {
  return (
    <TaskBlock inForm={inForm} title="Check" headingId="remediation-task-check-heading"
      action={href && <Button label="Open check" variant="secondary" href={href} />}>
      <WrittenText as="p">{check.description}</WrittenText>
      {check.observations.length > 0 && (
        <Rows aria-label="Observations">
          {check.observations.map((observation) => (
            <ListItem
              key={`${observation.recordedAt}-${observation.label}`}
              label={observation.label}
              description={(
                <TightStack>
                  <WrittenText>{observation.detail}</WrittenText>
                  <Text type="supporting" color="secondary"><DateText value={observation.recordedAt} withTime /></Text>
                </TightStack>
              )}
            />
          ))}
        </Rows>
      )}
    </TaskBlock>
  );
}

/** Link to the external finding record for members who may open External findings. */
function TaskFinding({ href }: { href: string }) {
  return (
    <TaskBlock inForm title="External finding" headingId="remediation-task-finding-heading"
      action={<Button label="Open finding" variant="secondary" href={href} />} />
  );
}

/** Vendor and finding details for a vendor finding remediation task, with a link to the vendor record when permitted. */
function TaskVendor({ vendor, href, inForm }: { vendor: VendorSource; href?: string; inForm: boolean }) {
  return (
    <TaskBlock inForm={inForm} title="Vendor finding" headingId="remediation-task-vendor-heading"
      action={href && <Button label="Open vendor" variant="secondary" href={href} />}>
      <Facts placement="peek">
        <MetadataListItem label="Vendor">{vendor.vendorName}</MetadataListItem>
        <MetadataListItem label="Finding">{vendor.findingTitle}</MetadataListItem>
      </Facts>
    </TaskBlock>
  );
}

function formatDsrRights(rights: readonly string[]): string {
  if (rights.length === 0) return "No right recorded";
  return rights
    .map((right) => (Object.hasOwn(RIGHT_TYPE_LABELS, right) ? RIGHT_TYPE_LABELS[right as DsrRightType] : right))
    .join(", ");
}

/** Pseudonymised data subject request rights, with a link to the request when permitted. */
function TaskDataSubjectRequest({ dsr, href, inForm }: {
  dsr: DataSubjectRequestSource;
  href?: string;
  inForm: boolean;
}) {
  return (
    <TaskBlock inForm={inForm} title="Data subject request" headingId="remediation-task-dsr-heading"
      action={href && <Button label="Open request" variant="secondary" href={href} />}>
      <Facts placement="peek">
        <MetadataListItem label="Rights">{formatDsrRights(dsr.requestTypes)}</MetadataListItem>
      </Facts>
    </TaskBlock>
  );
}

/**
 * Shared remediation task drawer opened from My work and Home for check tasks, external-finding
 * tasks, vendor-finding tasks, and data-subject-request tasks. Supports assignee fix recording and
 * replacement, program management verification (with separation of duties), sending a recorded fix
 * back with a reason, task history, and linking to the underlying check, finding, vendor, or request.
 */
export default function RemediationTaskDrawer({
  access,
  taskId,
  originLabel,
  currentCheckId,
  currentDsrId,
  onClose,
  onFixed,
  onAccessError,
}: {
  access: WorkspaceAccess;
  taskId: string;
  originLabel?: string;
  /** When opened from a check's own detail page, omit the redundant `Open check` link. */
  currentCheckId?: string;
  /** When opened from a data subject request's own detail page, omit the redundant `Open request` link. */
  currentDsrId?: string;
  onClose: () => void;
  /** The task changed state (fix recorded/replaced, verified, sent back, or closed by decision): refresh the queue. */
  onFixed: (message: string) => void;
  onAccessError: (failure: unknown) => void;
}) {
  const [loaded, setLoaded] = useState<Loaded>({ kind: "loading" });
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [classification, setClassification] = useState<Classification>("internal");
  const [replacing, setReplacing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sendBackOpen, setSendBackOpen] = useState(false);
  const [sendingBack, setSendingBack] = useState(false);
  const [sendBackError, setSendBackError] = useState("");
  const [closeDecisionOpen, setCloseDecisionOpen] = useState(false);
  const [closingByDecision, setClosingByDecision] = useState(false);
  const [closeDecisionError, setCloseDecisionError] = useState("");
  const [notRelevantOpen, setNotRelevantOpen] = useState(false);
  const [notRelevantError, setNotRelevantError] = useState("");
  const controller = useRef<AbortController | null>(null);
  const requestId = useRef<string | undefined>(undefined);
  const onAccessErrorRef = useRef(onAccessError);
  useEffect(() => {
    onAccessErrorRef.current = onAccessError;
  }, [onAccessError]);

  const resetFixForm = useCallback(() => {
    setFile(null);
    setTitle("");
    setClassification("internal");
    setReplacing(false);
    requestId.current = undefined;
  }, []);

  const load = useCallback(() => {
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    resetFixForm();
    setError("");
    setSendBackOpen(false);
    setSendBackError("");
    setCloseDecisionOpen(false);
    setCloseDecisionError("");
    setNotRelevantOpen(false);
    setNotRelevantError("");
    setLoaded({ kind: "loading" });
    readRemediationTask(taskId, withRequestTimeout(current.signal)).then((task) => {
      if (!current.signal.aborted) setLoaded({ kind: "ready", task });
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) setLoaded({ kind: "unavailable" });
      else if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessErrorRef.current(failure);
      } else setLoaded({ kind: "error" });
    });
  }, [taskId, resetFixForm]);

  useEffect(() => {
    load();
    return () => controller.current?.abort();
  }, [load]);

  if (loaded.kind !== "ready") {
    return (
      <PeekPanel title="Remediation task" isOpen onClose={onClose}>
        {loaded.kind === "loading" && (
          <RegionSkeleton label="Loading remediation task" rows={3} />
        )}
        {loaded.kind === "unavailable" && (
          <PageFailure kind="denied" title="This task is not available to you." />
        )}
        {loaded.kind === "error" && (
          <PageFailure
            kind="load"
            title="Could not load the remediation task."
            onRetry={load}
          />
        )}
      </PeekPanel>
    );
  }

  const { task } = loaded;
  const retrospective = isRetrospectiveConnectorTask(task);
  const byFix = closesByFixDocument(task);
  const open = task.status === "open";
  const active = open || task.status === "fixed";
  const operator = meets(access, "any_internal_member");
  const isAssignee = !task.unowned && task.owner?.id === access.memberId;
  const takesFix = byFix && open && !task.fixDocument && isAssignee;
  const canReplace = byFix && task.status === "fixed" && isAssignee;
  const canCloseByDecision = retrospective && open && !task.fixDocument && access.role === "operator"
    && reachesSection(access, "assignRemediation");
  // Only sources that close by decision and are not a check may be closed as not relevant.
  const canMarkNotRelevant = open && !task.fixDocument && reachesSection(access, "verifyRemediation")
    && (task.sourceKind === "vendor_finding" || task.sourceKind === "data_subject_request");
  const mayManageFix = byFix && task.status === "fixed" && reachesSection(access, "verifyRemediation");
  // Another member verifies a fix, unless no one else in the workspace holds program management.
  const verifies = mayManageFix && (task.fixedBy?.id !== access.memberId || task.fixerMayVerify);
  const maySendBack = mayManageFix;
  const showFixForm = takesFix || (canReplace && replacing);
  const name = title.trim();
  const checkLink = task.checkId && task.checkId !== currentCheckId && !lacksViewCapability(access, "evidence")
    ? evidenceHref(task.checkId)
    : undefined;
  const connectorLink = providerHref(task.provider, access);
  const connectorLinkLabel = task.provider ? `Open ${providerLabel(task.provider)}` : undefined;
  const findingLink = task.sourceKind === "external_finding" && task.sourceId && !lacksViewCapability(access, "findings")
    ? workspaceHref("findings", { finding: task.sourceId, tab: "remediation" })
    : undefined;
  const vendorLink = task.sourceKind === "vendor_finding" && task.vendor && !lacksViewCapability(access, "vendors")
    ? vendorHref(task.vendor.vendorId, task.id)
    : undefined;
  const dsrLink = task.sourceKind === "data_subject_request"
    && task.dataSubjectRequest
    && task.dataSubjectRequest.dsrId !== currentDsrId
    && !isRoleRestricted(access, "data-subject-requests")
    ? dsrDetailHref(task.dataSubjectRequest.dsrId)
    : undefined;
  const nonconformityLink = task.sourceKind === "nonconformity"
    && task.sourceId
    && !isRoleRestricted(access, "internal-audits")
    ? nonconformityHref(task.sourceId)
    : undefined;
  const controlReviewLink = task.sourceKind === "control_review"
    && task.controlReview
    && !isRoleRestricted(access, "controls")
    ? scopedControlHref(task.controlReview.controlId, task.controlReview.controlRevision)
    : undefined;

  function submitFix() {
    if (busy || !file || !name) return;
    requestId.current ??= createRequestId();
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    recordRemediationFix(access, task.id, { file, title: name, classification, requestId: requestId.current }, current.signal).then(() => {
      onFixed(replacing ? "Fix replaced. It waits for verification." : "Fix recorded. It waits for verification.");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessErrorRef.current(failure);
      else if (failure instanceof ApiError && failure.status === 404) setLoaded({ kind: "unavailable" });
      else if (failure instanceof ApiError && failure.status === 409) {
        // Reloading aborts this submission, so clear busy before re-reading the task.
        setBusy(false);
        load();
      } else {
        setError(replacing ? "Could not replace the fix. Try again." : "Could not record the fix. Try again.");
      }
    }).finally(() => {
      if (!current.signal.aborted) setBusy(false);
    });
  }

  function verify() {
    if (busy) return;
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    verifyRemediationFix(access, task.id, withRequestTimeout(current.signal)).then(() => {
      onFixed("Fix verified. The task is closed.");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessErrorRef.current(failure);
      else if (failure instanceof ApiError && failure.status === 404) setLoaded({ kind: "unavailable" });
      else if (failure instanceof ApiError && failure.status === 409) {
        setBusy(false);
        load();
      } else {
        setError("Could not verify the fix. Try again.");
      }
    }).finally(() => {
      if (!current.signal.aborted) setBusy(false);
    });
  }

  function openSendBack() {
    setError("");
    setSendBackError("");
    setSendBackOpen(true);
  }

  function closeSendBack() {
    if (sendingBack) return;
    setSendBackOpen(false);
    setSendBackError("");
  }

  function sendBack(reason: string) {
    if (sendingBack) return;
    const current = new AbortController();
    controller.current = current;
    setSendingBack(true);
    setSendBackError("");
    sendBackRemediationFix(access, task.id, reason, withRequestTimeout(current.signal)).then(() => {
      setSendingBack(false);
      setSendBackOpen(false);
      onFixed("Fix sent back. The task returned to its assignee.");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      setSendingBack(false);
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        setSendBackOpen(false);
        onAccessErrorRef.current(failure);
      } else if (failure instanceof ApiError && failure.status === 404) {
        setSendBackOpen(false);
        setLoaded({ kind: "unavailable" });
      } else if (failure instanceof ApiError && failure.status === 409) {
        setSendBackOpen(false);
        load();
      } else {
        setSendBackError("Could not send the fix back. Try again.");
      }
    });
  }

  function openCloseDecision() {
    setError("");
    setCloseDecisionError("");
    setCloseDecisionOpen(true);
  }

  function closeCloseDecision() {
    if (closingByDecision) return;
    setCloseDecisionOpen(false);
    setCloseDecisionError("");
  }

  function submitCloseDecision(note: string) {
    if (closingByDecision) return;
    const current = new AbortController();
    controller.current = current;
    setClosingByDecision(true);
    setCloseDecisionError("");
    closeRemediationTask(access, task.id, note, withRequestTimeout(current.signal)).then(() => {
      setClosingByDecision(false);
      setCloseDecisionOpen(false);
      onFixed("Task closed by decision");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      setClosingByDecision(false);
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        setCloseDecisionOpen(false);
        onAccessErrorRef.current(failure);
      } else if (failure instanceof ApiError && failure.status === 404) {
        setCloseDecisionOpen(false);
        setLoaded({ kind: "unavailable" });
      } else if (failure instanceof ApiError && failure.status === 409) {
        setCloseDecisionOpen(false);
        load();
      } else {
        setCloseDecisionError("Could not close the task. Try again.");
      }
    });
  }

  function openNotRelevant() {
    setError("");
    setNotRelevantError("");
    setNotRelevantOpen(true);
  }

  function closeNotRelevant() {
    if (closingByDecision) return;
    setNotRelevantOpen(false);
    setNotRelevantError("");
  }

  function submitNotRelevant(justification: string) {
    if (closingByDecision) return;
    const current = new AbortController();
    controller.current = current;
    setClosingByDecision(true);
    setNotRelevantError("");
    closeRemediationTask(access, task.id, justification, withRequestTimeout(current.signal), true).then(() => {
      setClosingByDecision(false);
      setNotRelevantOpen(false);
      onFixed("Task marked not relevant");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      setClosingByDecision(false);
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        setNotRelevantOpen(false);
        onAccessErrorRef.current(failure);
      } else if (failure instanceof ApiError && failure.status === 404) {
        setNotRelevantOpen(false);
        setLoaded({ kind: "unavailable" });
      } else if (failure instanceof ApiError && failure.code === "remediation_self_verification") {
        setNotRelevantError("This task is yours, so another member with program management decides this.");
      } else if (failure instanceof ApiError && failure.status === 409) {
        setNotRelevantOpen(false);
        load();
      } else {
        setNotRelevantError("Could not mark the task not relevant. Try again.");
      }
    });
  }

  function startReplace() {
    setError("");
    setFile(null);
    setTitle("");
    setClassification("internal");
    requestId.current = undefined;
    setReplacing(true);
  }

  function cancelReplace() {
    setError("");
    resetFixForm();
  }

  const fixFacts = byFix && task.fixedAt !== null;
  const verified = task.status === "verified";
  const closed = verified || task.status === "closed_without_proof";
  const hint = showFixForm || verifies ? undefined : closureHint(task);
  const showsAssignee = !fixFacts
    && (task.sourceKind === "connector_check"
      || task.sourceKind === "external_finding"
      || task.sourceKind === "vendor_finding"
      || task.sourceKind === "data_subject_request"
      || task.sourceKind === "nonconformity"
      || task.sourceKind === "control_review")
    && (Boolean(task.owner) || (open && task.unowned));

  const secondaryActions = replacing ? (
    <Button label="Keep recorded fix" variant="secondary" isDisabled={busy} onClick={cancelReplace} />
  ) : takesFix && canCloseByDecision ? (
    <Button
      label="Close by decision"
      variant="secondary"
      isDisabled={busy || closingByDecision}
      onClick={openCloseDecision}
    />
  ) : maySendBack && canReplace ? (
    <MoreMenu
      label="More actions for this fix"
      alignment="end"
      isDisabled={busy}
      items={[
        { id: "send-back", label: "Send back", onClick: openSendBack },
        { id: "replace-fix", label: "Replace fix", onClick: startReplace },
      ]}
    />
  ) : maySendBack ? (
    <Button label="Send back" variant="secondary" isDisabled={busy} onClick={openSendBack} />
  ) : canReplace ? (
    <Button label="Replace fix" variant="secondary" isDisabled={busy} onClick={startReplace} />
  ) : takesFix && canMarkNotRelevant ? (
    <MoreMenu
      label="More actions for this task"
      alignment="end"
      isDisabled={busy || closingByDecision}
      items={[{ id: "not-relevant", label: "Mark not relevant", onClick: openNotRelevant }]}
    />
  ) : undefined;

  const submitAction = showFixForm ? submitFix : verifies ? verify : undefined;
  const submitLabel = replacing ? "Replace fix" : verifies ? "Verify fix" : "Record fix";
  const disabledReason = showFixForm && !file
    ? "Choose the fix document."
    : showFixForm && !name
      ? "Name the fix document."
      : !showFixForm && mayManageFix && !verifies
        ? "You recorded this fix, so another member with program management verifies it."
        : undefined;

  const isInteractive = showFixForm || verifies || maySendBack || canReplace;

  const taskFacts = (
        <Facts placement="peek">
          <MetadataListItem label="Status">
            <TightStack>
              <RemediationStatusText
                status={task.status}
                closedByDecision={task.closedBy === "decision"}
                notRelevant={task.closedBy === "not_relevant"}
              />
              {hint && <Text color="secondary">{hint}</Text>}
            </TightStack>
          </MetadataListItem>
          {task.checkDetail && (
            <MetadataListItem label="Result"><CheckResultBadge result={task.checkDetail.result} /></MetadataListItem>
          )}
          <TaskSourceFacts
            provider={task.provider}
            selfReported={task.checkDetail?.selfReported}
            access={access}
          />
          {showsAssignee && (
            <MetadataListItem label="Assignee">
              <Person
                person={open && task.unowned ? null : task.owner}
                operator={active && task.unowned && operator ? false : undefined}
              />
            </MetadataListItem>
          )}
          {task.dueOn && !closed && (
            <MetadataListItem label="Due">
              <DueText date={task.dueOn} state={task.overdue ? "overdue" : "none"} />
            </MetadataListItem>
          )}
          {fixFacts && (
            <MetadataListItem label="Fixed by"><TaskActor person={task.fixedBy} at={task.fixedAt} /></MetadataListItem>
          )}
          {task.fixDocument && (
            <MetadataListItem label="Fix document"><FixDocumentFact document={task.fixDocument} access={access} /></MetadataListItem>
          )}
          {/* A task a later run or a decision closed names that closure below, not a verifier of the fix. */}
          {fixFacts && verified && task.closedBy !== "run" && task.closedBy !== "decision"
            && task.closedBy !== "not_relevant" && (
            <MetadataListItem label="Verified by">
              <TaskActor person={task.verifiedBy} at={task.verifiedAt} selfVerified={task.selfVerified} />
            </MetadataListItem>
          )}
          {verified && (task.closedBy === "decision" || task.closedBy === "not_relevant") && (
            <>
              <MetadataListItem label="Closed by">
                <TaskActor person={task.verifiedBy} at={task.verifiedAt} />
              </MetadataListItem>
              {task.closureNote && (
                <MetadataListItem label={task.closedBy === "not_relevant" ? "Reason" : "Closure note"}>
                  <WrittenText>{task.closureNote}</WrittenText>
                </MetadataListItem>
              )}
            </>
          )}
          {verified && task.closedBy === "run" && task.proofCheckId && (
            <MetadataListItem label="Verified by">
              <TightStack>
                <TextLink href={evidenceHref(task.proofCheckId)} color="inherit">Later complete run passed</TextLink>
                {task.proofCheckedAt && (
                  <Text type="supporting" color="secondary"><DateText value={task.proofCheckedAt} withTime /></Text>
                )}
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>
  );

  const taskBody = (
    <OriginScope origin={originLabel}>
      <ContentStack>
        {isInteractive ? <FormSection title="Properties">{taskFacts}</FormSection> : taskFacts}
        {task.checkDetail && (
          <TaskCheck check={task.checkDetail} href={isInteractive ? checkLink : undefined} inForm={isInteractive} />
        )}
        {!task.checkDetail && findingLink && isInteractive && (
          <TaskFinding href={findingLink} />
        )}
        {!task.checkDetail && task.sourceKind === "vendor_finding" && task.vendor && (
          <TaskVendor vendor={task.vendor} href={isInteractive ? vendorLink : undefined} inForm={isInteractive} />
        )}
        {!task.checkDetail && task.sourceKind === "data_subject_request" && task.dataSubjectRequest && (
          <TaskDataSubjectRequest dsr={task.dataSubjectRequest} href={isInteractive ? dsrLink : undefined} inForm={isInteractive} />
        )}
        {task.history.length > 0 && (
          <TaskBlock inForm={isInteractive} title="Task history" headingId="remediation-task-history-heading">
            <RemediationHistoryList
              history={task.history}
              access={access}
              ariaLabel="Task history"
              openedAutomatically={task.openedAutomatically}
            />
          </TaskBlock>
        )}
        {showFixForm && (
          <FormSection title={replacing ? "Replace the fix" : "Record the fix"}>
            <FileInput
              label="Fix document"
              value={file}
              isDisabled={busy}
              onChange={(next) => {
                const chosen = Array.isArray(next) ? next[0] ?? null : next;
                setFile(chosen);
                requestId.current = undefined;
                if (chosen && !title.trim()) setTitle(chosen.name.replace(/\.[^.]+$/, ""));
              }}
            />
            <TextInput
              label="Document title"
              value={title}
              isDisabled={busy}
              onChange={(next) => { setTitle(next); requestId.current = undefined; }}
            />
            <Selector
              label="Classification"
              value={classification}
              isDisabled={busy}
              onChange={(value) => {
                if (value) {
                  setClassification(value as Classification);
                  requestId.current = undefined;
                }
              }}
              options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({
                value,
                label: classificationLabels[value],
              }))}
            />
          </FormSection>
        )}
      </ContentStack>
    </OriginScope>
  );

  const peekFooter = (canCloseByDecision || canMarkNotRelevant || checkLink || connectorLink || findingLink || vendorLink || dsrLink || nonconformityLink || controlReviewLink) ? (
    <OriginScope origin={originLabel}>
      <>
        {canCloseByDecision && (
          <Button
            label="Close by decision"
            variant="secondary"
            isDisabled={busy || closingByDecision}
            onClick={openCloseDecision}
          />
        )}
        {connectorLink && connectorLinkLabel && (
          <Button label={connectorLinkLabel} variant="secondary" href={connectorLink} />
        )}
        {checkLink && <Button label="Open check" variant="secondary" href={checkLink} />}
        {!checkLink && findingLink && <Button label="Open finding" variant="secondary" href={findingLink} />}
        {!checkLink && vendorLink && <Button label="Open vendor" variant="secondary" href={vendorLink} />}
        {!checkLink && dsrLink && <Button label="Open request" variant="secondary" href={dsrLink} />}
        {!checkLink && nonconformityLink && <Button label="Open nonconformity" variant="secondary" href={nonconformityLink} />}
        {!checkLink && controlReviewLink && <Button label="Open control" variant="secondary" href={controlReviewLink} />}
        {canMarkNotRelevant && (
          <MoreMenu
            label="More actions for this task"
            alignment="end"
            isDisabled={busy || closingByDecision}
            items={[{ id: "not-relevant", label: "Mark not relevant", onClick: openNotRelevant }]}
          />
        )}
      </>
    </OriginScope>
  ) : undefined;

  const closeDecisionDialog = (
    <OverlayPresence value={closeDecisionOpen && canCloseByDecision}>
      <CloseDecisionDialog
        taskTitle={task.title}
        busy={closingByDecision}
        error={closeDecisionError}
        onSubmit={submitCloseDecision}
        onClose={closeCloseDecision}
      />
    </OverlayPresence>
  );

  const notRelevantDialog = (
    <OverlayPresence value={notRelevantOpen && canMarkNotRelevant}>
      <NotRelevantDialog
        taskTitle={task.title}
        busy={closingByDecision}
        error={notRelevantError}
        onSubmit={submitNotRelevant}
        onClose={closeNotRelevant}
      />
    </OverlayPresence>
  );

  if (!isInteractive) {
    return (
      <>
        <PeekPanel
          title={task.title}
          subtitle={drawerSubtitle(task)}
          isOpen
          wholeTimes
          onClose={onClose}
          footer={peekFooter}
        >
          {taskBody}
        </PeekPanel>
        {closeDecisionDialog}
        {notRelevantDialog}
      </>
    );
  }

  return (
    <>
      <FormDrawer
        title={task.title}
        subtitle={drawerSubtitle(task)}
        size="wide"
        onClose={onClose}
        isSubmitting={busy || sendingBack || closingByDecision}
        isDirty={showFixForm && (file !== null || title !== "" || classification !== "internal")}
        onSubmit={submitAction}
        submitLabel={submitLabel}
        cancelLabel={showFixForm || verifies ? "Cancel" : "Close"}
        secondaryActions={secondaryActions}
        error={error}
        disabledReason={disabledReason}
      >
        {taskBody}
      </FormDrawer>
      <OverlayPresence value={sendBackOpen && maySendBack}>
        <SendBackFixDialog
          taskTitle={task.title}
          busy={sendingBack}
          error={sendBackError}
          onSubmit={sendBack}
          onClose={closeSendBack}
        />
      </OverlayPresence>
      {closeDecisionDialog}
      {notRelevantDialog}
    </>
  );
}
