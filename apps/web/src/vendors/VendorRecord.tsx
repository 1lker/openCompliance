import { lifecycleEntry } from "../ui/status/LifecycleText";
import { vendorPublicSignalsQuery } from "./publicSignals";
import { CommentCount } from "../comments/CommentCount";
import { RecordStatusSelect } from "../ui/status/RecordStatusSelect";
import { TabCount } from "../ui/layout/TabCount";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { useTranslation } from "react-i18next";
import { RecordNavigation, useRecordPanel, type PanelSection } from "../ui/layout/RecordNavigation";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import RecordComments from "../comments/RecordComments";
import { documentSearch } from "../evidence-documents/route";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { personInSentence } from "../program-scope/ScopeRecords";
import { hrefForViewSearch } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import {
  Actions,
  ContentStack,
  DetailRegion,
  Facts,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  Rows,
  TightStack,
  type FactItem,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { OwnerField } from "../ui/people/OwnerField";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { meets, reachesSection, READ_VENDOR_CATALOG_REQUIRES } from "../workspace-session/capabilities";
import { isHttpsLink, vendorMark } from "./catalog";
import { CatalogFacts } from "./CatalogFacts";
import { FindingRemediation } from "./FindingRemediation";
import { catalogQuery } from "./queries";
import { canReadReviewQuestions } from "./questionnaireRules";
import { buildVendorSearch, vendorQuestionnaireHref, type VendorRoute, type VendorTab } from "./route";
import {
  listVendors,
  changeVendor,
  dataSharedLabels,
  decisionLabels,
  dispositionLabels,
  processingRoleLabels,
  tierLabels,
  type Tiering,
  type Vendor,
  type VendorDetail,
  type VendorReview,
  type VendorTier,
} from "./transport";
import type { Loaded } from "./useVendors";
import type { VendorTask } from "./VendorDrawers";
import {
  CertificateText, NO_DOCUMENT, ReviewDue, VendorRiskText, VendorStatusText, VendorTreatmentText,
} from "./VendorFacts";
import { History } from "./VendorHistory";
import { RecordNotFound } from "../ui/states";
import { TransferAssessments } from "./TransferAssessments";
import { VendorSignals } from "./VendorSignals";
import { TextLink } from "../ui/layout/TextLink";

export type VendorCapabilities = {
  canManage: boolean;
  canApprove: boolean;
};

/** True until the vendor's first review is recorded. */
export function awaitsFirstReview(vendor: Vendor): boolean {
  return vendor.lastReviewedOn === null;
}

/**
 * The one primary action of a vendor record. An ended vendor offers none. A vendor with a tier and no review yet
 * starts its review before it is approved or put in use; once a review exists the primary is the next step of
 * the vendor's life.
 */
export function primaryTask(
  vendor: Vendor,
  { canManage, canApprove }: VendorCapabilities = { canManage: true, canApprove: true },
): VendorTask | null {
  if (vendor.status === "ended") return null;
  if (canManage) {
    if (!vendor.tier) return "tier";
    if (awaitsFirstReview(vendor)) return "review";
    if (vendor.status === "proposed") return canApprove ? "approve" : null;
    if (vendor.status === "approved") return "use";
    return "review";
  }
  if (canApprove && vendor.status === "proposed") return "approve";
  return null;
}

/** Button labels of the tasks that have one; a typed constant, so a label read by its key is never empty. */
export const primaryLabels = {
  tier: "Answer tier questions",
  approve: "Approve",
  use: "Mark in use",
  review: "Record review",
} as const satisfies Partial<Record<VendorTask, string>>;

/** The label of a task's button: the first review is started, a later one is recorded. */
export function primaryLabel(task: VendorTask, vendor: Vendor): string {
  return task === "review" && awaitsFirstReview(vendor) ? "Start review" : (primaryLabels as Partial<Record<VendorTask, string>>)[task] ?? "";
}

/**
 * The "..." items of a vendor that can be managed: every step the vendor can take that is not the primary action,
 * offboarding last. `startsAtQuestionnaire` is true when the primary action opens the review questionnaire, so a
 * review can still be recorded directly.
 */
export function vendorMenuItems(
  vendor: Vendor,
  primary: VendorTask | null,
  { canApprove, startsAtQuestionnaire }: { canApprove: boolean; startsAtQuestionnaire: boolean },
  run: (task: VendorTask) => void,
): MoreMenuProps["items"] {
  const items = vendorDetailItems(vendor, primary, startsAtQuestionnaire, run);
  const transitions = vendorTransitions(vendor, { canApprove, canManage: true }, run);
  return [
    ...items,
    ...transitions.filter((item) => !item.variant && item.task !== primary),
    ...(items.length ? [{ type: "divider" as const }] : []),
    ...transitions.filter((item) => item.variant),
  ];
}

function vendorDetailItems(vendor: Vendor, primary: VendorTask | null, startsAtQuestionnaire: boolean, run: (task: VendorTask) => void) {
  if (vendor.status === "ended") return [];
  const recordsReview = vendor.tier && (primary !== "review" || startsAtQuestionnaire);
  return [
    { label: "Edit details", onClick: () => run("edit") },
    ...(primary !== "tier" ? [{ label: primaryLabels.tier, onClick: () => run("tier") }] : []),
    { label: "Assess risk", onClick: () => run("risk") },
    ...(recordsReview ? [{ label: "Record review", onClick: () => run("review") }] : []),
  ];
}

function vendorTransitions(vendor: Vendor, { canApprove, canManage }: VendorCapabilities, run: (task: VendorTask) => void) {
  const transition = (task: VendorTask, label: string, variant?: "destructive") => ({
    task, label, variant, onClick: () => run(task),
  });
  if (vendor.status === "ended") return canManage ? [transition("reopen", "Reopen vendor")] : [];
  return [
    ...(canApprove && vendor.status === "proposed" && (vendor.tier || !canManage)
      ? [transition("approve", primaryLabels.approve)] : []),
    ...(canManage && vendor.tier && vendor.status === "approved" ? [transition("use", primaryLabels.use)] : []),
    ...(canManage ? [transition("offboard", "Offboard", "destructive")] : []),
  ];
}

export interface VendorRecordProps {
  route: VendorRoute;
  state: Loaded<VendorDetail>;
  access: WorkspaceAccess;
  overlays?: ReactNode;
  onTask: (task: VendorTask) => void;
  onRetry: () => void;
  onOwnerSaved: (vendor: Vendor) => void;
  onSaved: (message: string) => void;
  onBack: () => void;
  onTab: (tab: VendorTab) => void;
  onAccessChange: (error?: ApiError) => void;
}

export function VendorRecord({
  route, state, access, overlays, onTask, onRetry, onOwnerSaved, onSaved, onBack, onTab, onAccessChange,
}: VendorRecordProps) {
  const heading = useRef<HTMLHeadingElement>(null);
  const host = usePageHostContext();
  const { t } = useTranslation("recordNavigation");
  const canManage = reachesSection(access, "manageVendors");
  const canApprove = reachesSection(access, "approveVendor");
  const detail = state.data;
  const vendorId = detail?.vendor.id;
  const signals = useQuery({
    ...vendorPublicSignalsQuery(access, vendorId ?? ""),
    enabled: canManage && Boolean(vendorId),
  });
  const panel = useRecordPanel(vendorId ? `vendor/${vendorId}` : null);
  useRecordTitle(detail?.vendor.name);
  // A link to a remediation item brings that item into view; the heading takes focus otherwise.
  const itemShown = !!route.item && !!detail?.reviews.some((review) =>
    review.findings.some((finding) => finding.remediation?.id === route.item));
  useEffect(() => { if (vendorId && !itemShown) heading.current?.focus(); }, [vendorId, itemShown]);
  const runTask = (task: VendorTask) => onTask(task);
  const backHref = hrefForViewSearch(buildVendorSearch({ ...route, vendorId: null, questionnaire: false }));
  const crumbs = (
    <Breadcrumbs label="Vendor navigation">
      <BreadcrumbItem href={backHref}
        onClick={(event) => { event.preventDefault(); onBack(); }}>Vendors</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{detail?.vendor.name ?? "Vendor"}</BreadcrumbItem>
    </Breadcrumbs>
  );
  const resolvedCrumbs = (
    <WayfindingBreadcrumbs
      areaBreadcrumbs={host?.areaBreadcrumbs}
      screenBreadcrumbs={crumbs}
    />
  );
  if (state.status === "missing") {
    return (
      <Page type="record" title="Vendor" breadcrumbs={resolvedCrumbs} overlays={overlays}>
        <RecordNotFound title="Vendor not found" back={{ href: backHref, label: "Back to vendors" }} />
      </Page>
    );
  }
  if (!detail) {
    if (state.status === "loading") {
      return (
        <Page type="record" hideHeader overlays={overlays}>
          <ContentStack>
            {resolvedCrumbs}
            <PageSkeleton kind="record" label="Loading vendor" />
          </ContentStack>
        </Page>
      );
    }
    return (
      <Page type="record" title="Vendor" breadcrumbs={crumbs} overlays={overlays}>
        <PageFailure kind="load" title="The vendor could not be loaded." onRetry={onRetry} />
      </Page>
    );
  }
  const vendor = detail.vendor;
  const mark = vendorMark(vendor.catalogVendorId) ?? undefined;
  const primary = primaryTask(vendor, { canManage, canApprove });
  const transitions = vendorTransitions(vendor, { canManage, canApprove }, runTask);
  const canOpenQuestionnaire = canReadReviewQuestions(access) && vendor.tier !== null && vendor.status !== "ended";
  // The first review starts at the questionnaire when the viewer can read it, and otherwise at the review form.
  const startsAtQuestionnaire = primary === "review" && awaitsFirstReview(vendor) && canOpenQuestionnaire;
  const menu = canManage ? vendorDetailItems(vendor, primary, startsAtQuestionnaire, runTask) : [];
  const questionnaireLink = canOpenQuestionnaire && !startsAtQuestionnaire ? (
    <Button
      label="Review questionnaire"
      variant="secondary"
      href={vendorQuestionnaireHref(route, vendor.id)}
    />
  ) : null;
  // The record assesses risk from its Risk region, so its menu does not repeat that action.
  const isAssessRisk = (item: (typeof menu)[number]) => "label" in item && item.label === "Assess risk";
  const assessesRisk = menu.some(isAssessRisk);
  const recordMenu = menu.filter((item) => !isAssessRisk(item));
  const headerMenu = recordMenu.length > 0 ? <PageHeaderMenu label={`More actions for ${vendor.name}`} items={recordMenu} /> : null;
  const secondaryActions = questionnaireLink && headerMenu ? (
    <Actions>
      {questionnaireLink}
      {headerMenu}
    </Actions>
  ) : (questionnaireLink ?? headerMenu ?? undefined);
  // Public signals are read for those who manage vendors; anyone else opening that tab sees the reviews.
  const tab: VendorTab = route.tab === "signals" && !canManage ? "reviews" : route.tab;

  const summaryFacts = (
    <ContentStack as="section" aria-label="Vendor summary">
      <Facts
        placement="page"
        items={[
          {
            label: "Owner",
            value: (
              <OwnerField
                access={access}
                owner={vendor.owner}
                canChange={canManage && vendor.status !== "ended"}
                onSave={async (ownerMemberId, requestId) => {
                  const { vendor: updated } = await changeVendor(access, vendor, "owner", requestId, { ownerMemberId }, new AbortController().signal);
                  onOwnerSaved(updated);
                }}
                onReload={onRetry}
                onAuthFailure={onAccessChange}
              />
            ),
          },
          {
            label: "Tier",
            value: (
              <Text color={vendor.tier ? undefined : "secondary"}>
                {vendor.tier ? tierLabels[vendor.tier] : "No tier"}
              </Text>
            ),
          },
          { label: "Next review", value: <ReviewDue vendor={vendor} /> },
          { label: "Certificate", value: <CertificateText vendor={vendor} showDocument={false} /> },
        ]}
      />
    </ContentStack>
  );

  const sections: PanelSection<VendorTab>[] = [
    { id: "reviews", label: t("reviews"), icon: "oc:applicability", endContent: <TabCount value={detail.reviews.length} /> },
    { id: "details", label: t("details"), icon: "oc:workspace" },
    ...(canManage ? [{
      id: "signals" as const, label: t("signals"), icon: "oc:markCloud" as const,
      endContent: <TabCount value={signals.data?.domains.length} />,
    }] : []),
    { id: "history", label: t("history"), icon: "oc:activityLog" },
    { id: "comments", label: t("comments"), icon: "oc:markChat",
      endContent: <CommentCount access={access} kind="vendor" recordId={vendor.id} /> },
  ];
  const href = (vendorId: string, tab: VendorTab) =>
    hrefForViewSearch(buildVendorSearch({ ...route, vendorId, tab, item: null }));
  const navigation = (
    <RecordNavigation key={vendor.id} target={panel} title={vendor.name}
      back={{ href: backHref, label: t("vendors") }} label={t("vendorSections")} current={tab}
      sections={sections.map((section) => ({
        ...section, href: href(vendor.id, section.id), onSelect: () => onTab(section.id),
      }))}
      source={{
        access, kind: "vendor", id: vendor.id, switchLabel: t("vendor"), onAccessChange,
        href: (id) => href(id, tab),
        read: async (search, cursor, signal) => {
          const page = await listVendors({ view: "all", search }, cursor, signal);
          return {
            access: page.access, next: page.nextBefore,
            records: page.vendors.map(({ id, name }) => ({ id, label: name })),
          };
        },
      }}
    />
  );

  const notice = state.status === "failed" ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title="The vendor could not be refreshed."
      description="Showing the last loaded record."
      onRetry={onRetry}
    />
  ) : undefined;

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title={vendor.name}
      mark={mark}
      headingRef={heading}
      status={!transitions.length && <VendorStatusText status={vendor.status} />}
      primaryAction={(
        <>
          {transitions.length > 0 && (
            <RecordStatusSelect label="Vendor status" value={lifecycleEntry("vendor", vendor.status).label} transitions={transitions} />
          )}
          {primary && (
            startsAtQuestionnaire
              ? <Button label={primaryLabel(primary, vendor)} variant="primary" href={vendorQuestionnaireHref(route, vendor.id)} />
              : <Button label={primaryLabel(primary, vendor)} variant="primary" onClick={() => runTask(primary)} />
          )}
        </>
      )}
      secondaryActions={secondaryActions}
      tabs={!panel && navigation}
      facts={summaryFacts}
      notice={notice}
      overlays={<>{panel && navigation}{overlays}</>}
    >
      {tab === "reviews" && (
        <Reviews
          detail={detail}
          access={access}
          primary={primary}
          startsAtQuestionnaire={startsAtQuestionnaire}
          item={route.item}
          onRecord={() => runTask(vendor.tier ? "review" : "tier")}
          onSaved={onSaved}
          onAccessChange={onAccessChange}
        />
      )}
      {tab === "details" && (
        <Details onAccessChange={onAccessChange} access={access} vendor={vendor} tiering={detail.tiering}
          onAssessRisk={assessesRisk ? () => runTask("risk") : undefined} />
      )}
      {tab === "signals" && (
        <VendorSignals key={`signals:${vendor.id}`} access={access} vendor={vendor} onAccessChange={onAccessChange} />
      )}
      {tab === "history" && (
        <History key={`${vendor.id}:${vendor.revision}`} vendorId={vendor.id} revisions={detail.revisions}
          nextBefore={detail.revisionsNextBefore} tiering={detail.tiering} onAccessChange={onAccessChange} />
      )}
      {tab === "comments" && (
        <RecordComments key={`comments:${vendor.id}`} access={access} kind="vendor" recordId={vendor.id}
          onAccessError={(failure) => onAccessChange(failure instanceof ApiError ? failure : undefined)} />
      )}
    </Page>
  );
}

function Reviews({ detail, access, primary, startsAtQuestionnaire, item, onRecord, onSaved, onAccessChange }: {
  detail: VendorDetail;
  access: WorkspaceAccess;
  primary: VendorTask | null;
  startsAtQuestionnaire: boolean;
  item: string | null;
  onRecord: () => void;
  onSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const canManage = reachesSection(access, "manageVendors");
  if (detail.reviews.length === 0) {
    const ended = detail.vendor.status === "ended";
    const description = ended
      ? "No reviews were recorded before this vendor ended."
      : detail.vendor.tier
        ? startsAtQuestionnaire
          ? "Work through the review questionnaire first, or record a review directly when you already have a report or certificate."
          : "A review records what was examined, the findings, and the decision."
        : canManage
          ? "Answer the tier questions first; the tier sets what a review must examine."
          : "Tier questions have not been answered yet.";
    const action = !canManage || ended
      ? undefined
      : !detail.vendor.tier
        ? (primary === "tier" ? undefined : <Button label={primaryLabels.tier} variant="secondary" onClick={onRecord} />)
        : primary === "review" && !startsAtQuestionnaire
          ? undefined
          : <Button label="Record review" variant="secondary" onClick={onRecord} />;
    return (
      <EmptyState headingLevel={2} title={ended ? "No reviews recorded" : "No reviews yet"}
        description={description}
        actions={action} />
    );
  }
  return (
    <Rows aria-label="Reviews">
      {detail.reviews.map((review) => (
        <ReviewItem key={review.id} review={review} access={access} item={item} onSaved={onSaved}
          onAccessChange={onAccessChange} />
      ))}
    </Rows>
  );
}

function ReviewItem({ review, access, item, onSaved, onAccessChange }: {
  review: VendorReview;
  access: WorkspaceAccess;
  item: string | null;
  onSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const opensDocuments = access.role === "operator"
    && access.workspaceId !== "demo"
    && reachesSection(access, "evidenceDocuments");
  const examinedDocument = (document: NonNullable<VendorReview["report"]>) => (
    <Text dir="auto">
      {opensDocuments ? (
        <TextLink href={hrefForViewSearch(documentSearch(document.documentId))} type="inherit">
          {document.title}, version {document.version}
        </TextLink>
      ) : (
        `${document.title}, version ${document.version}`
      )}
      {document.uploadedThrough && <> · Uploaded<ThroughApiToken name={document.uploadedThrough} /></>}
    </Text>
  );
  const inAppAnswers = review.questionnaireAnswerCount ?? 0;
  const certificate = review.certificate;
  const examined: FactItem[] = [
    ...(review.report ? [{ label: "Report", value: examinedDocument(review.report) }] : []),
    ...(review.questionnaire || inAppAnswers > 0
      ? [{
        label: "Questionnaire",
        value: (
          <TightStack>
            {review.questionnaire && examinedDocument(review.questionnaire)}
            {inAppAnswers > 0 && (
              <Text>{inAppAnswers} {inAppAnswers === 1 ? "answer" : "answers"} recorded in app</Text>
            )}
          </TightStack>
        ),
      }]
      : []),
    ...(certificate
      ? [{
        label: "Certificate",
        value: (
          <TightStack>
            <Text dir="auto">{certificate.name}, expires <DateText value={certificate.expiresOn} /></Text>
            {certificate.document
              ? examinedDocument(certificate.document)
              : <Text type="supporting" color="secondary">{NO_DOCUMENT}</Text>}
          </TightStack>
        ),
      }]
      : []),
    ...(review.publicSignals
      ? [{
        label: "Public signals",
        value: (
          <Text hasTabularNumbers>
            {review.publicSignals.met} of {review.publicSignals.total} signals
            {review.publicSignals.readAt && <>, read <DateText value={review.publicSignals.readAt} withTime /></>}
          </Text>
        ),
      }]
      : []),
  ];
  return (
    <ListItem
      label={(
        <ItemLines
          lead={<Heading level={3} accessibilityLevel={2}>Review of <DateText value={review.reviewedOn} /></Heading>}
          supporting={<InlineFacts items={[personInSentence(review.reviewer), decisionLabels[review.decision]]} />}
        />
      )}
      description={(
        <ContentStack>
          {review.decisionNotes && <Text>{review.decisionNotes}</Text>}
          {examined.length > 0
            ? <Facts placement="stack" items={examined} />
            : review.documentsNotShared === 0 && <Text color="secondary">Nothing examined was recorded.</Text>}
          {review.documentsNotShared > 0 && (
            <Text color="secondary">
              {review.documentsNotShared === 1 ? "1 examined document is" : `${review.documentsNotShared} examined documents are`} not
              shared with your engagement.
            </Text>
          )}
          {review.findings.length > 0 && (
            <ContentStack>
              <Text type="label" color="secondary">Findings</Text>
              {review.findings.map((finding) => (
                <FindingRemediation key={finding.id} finding={finding} access={access} linked={item}
                  onSaved={onSaved} onAccessChange={onAccessChange} />
              ))}
            </ContentStack>
          )}
        </ContentStack>
      )} />
  );
}

/**
 * The vendor's own pages the register keeps, each named for what it is. Only an https address is offered as a link:
 * the register's server takes no other, and a value that got into the data some other way is not a page to open.
 * Narrow, every link has a full touch height, so the links stack one to a line instead of wrapping with a wide gap.
 */
function VendorLinks({ vendor }: { vendor: Vendor }) {
  const id = useId();
  const narrow = useIsNarrow();
  const links = [
    ["Website", vendor.website],
    ["Trust page", vendor.trustPageUrl],
    ["Security page", vendor.securityPageUrl],
    ["Data processing agreement", vendor.dpaUrl],
    ["Subprocessor list", vendor.subprocessorsUrl],
  ].filter((link): link is [string, string] => typeof link[1] === "string" && isHttpsLink(link[1]));
  const items = links.map(([label, href]) => <TextLink key={label} href={href} isExternalLink>{label}</TextLink>);
  return (
    <Region title="Links" headingId={id}>
      {items.length === 0
        ? <Text color="secondary">None recorded</Text>
        : narrow ? <TightStack>{items}</TightStack> : <InlineRow>{items}</InlineRow>}
    </Region>
  );
}

const TIER_RANK: Record<VendorTier, number> = { low: 0, medium: 1, high: 2 };

function CatalogReference({ access, catalogVendorId }: { access: WorkspaceAccess; catalogVendorId: string }) {
  const id = useId();
  const canRead = meets(access, READ_VENDOR_CATALOG_REQUIRES);
  const catalog = useQuery({ ...catalogQuery(access), enabled: canRead });
  const entry = catalog.data?.vendors.find((vendor) => vendor.id === catalogVendorId);
  if (!canRead || !entry) return null;
  return (
    <Region title="Catalog reference" headingId={id}>
      <CatalogFacts access={access} vendor={entry} context="record" showDivider={false} />
    </Region>
  );
}

function Details({ onAccessChange, access, vendor, tiering, onAssessRisk }: {
  onAccessChange: (error?: ApiError) => void;
  access: WorkspaceAccess; vendor: Vendor; tiering: Tiering; onAssessRisk?: () => void;
}) {
  const baselineTier: VendorTier = tiering.dataShared.tiers[vendor.dataShared] ?? "low";
  const answers = tiering.questions
    .filter((question) => {
      if (vendor.tierAnswers?.[question.id]) return true;
      return question.options.some((option) => TIER_RANK[option.tier] > TIER_RANK[baselineTier]);
    })
    .map((question) => {
      const answer = question.options.find((option) => option.id === vendor.tierAnswers?.[question.id]);
      return { label: question.text, value: answer?.label ?? "Not answered" };
    });
  // A reason recorded while there was no agreement stays on the record after one is given.
  const agreementOnRecord = vendor.dpaReference && vendor.dpaSignedOn
    ? <>{vendor.dpaReference}, signed <DateText value={vendor.dpaSignedOn} /></>
    : vendor.dpaUrl ? "Linked below" : null;
  const agreement = agreementOnRecord
    ? vendor.dpaExemptionReason ? <>{agreementOnRecord}. Earlier reason there was none: {vendor.dpaExemptionReason}</> : agreementOnRecord
    : vendor.dpaExemptionReason ? `None: ${vendor.dpaExemptionReason}` : "No agreement recorded";
  const serviceItems: FactItem[] = [
    { label: "Data shared", value: dataSharedLabels[vendor.dataShared] },
    { label: "Processing role", value: processingRoleLabels[vendor.processingRole] },
    { label: "Country", value: vendor.country },
    { label: "Legal entity", value: vendor.legalEntity ?? "Not recorded" },
  ];
  const agreementItems: FactItem[] = [
    {
      label: "Approval",
      value: vendor.approvedOn && vendor.approvedBy ? (
        <TightStack>
          <Person person={vendor.approvedBy} secondary="Approver" inline />
          <Text>Approved <DateText value={vendor.approvedOn} />{vendor.approvalConditions ? `: ${vendor.approvalConditions}` : ""}</Text>
        </TightStack>
      ) : "Not approved yet",
    },
    {
      label: "Contract",
      value: vendor.contractReference && vendor.contractSignedOn
        ? <>{vendor.contractReference}, signed <DateText value={vendor.contractSignedOn} /></>
        : "No contract recorded",
    },
    { label: "Data processing agreement", value: agreement },
    ...(vendor.endedOn && vendor.dataDisposition
      ? [{
        label: "Offboarding",
        value: (
          <TightStack>
            <Text>Ended <DateText value={vendor.endedOn} /></Text>
            <Text>{dispositionLabels[vendor.dataDisposition]}: {vendor.dispositionConfirmation}</Text>
          </TightStack>
        ),
      }]
      : []),
  ];
  // Grouped the way a reviewer reads a vendor: what it does with our data and how risky that is, what is agreed with it,
  // how its tier was answered, then where its own pages are (DESIGN.md "Record page": headed regions, long text at a reading measure).
  return (
    <ContentStack>
      <DetailRegion title="Service">
        <WrittenText as="p" dir="auto">{vendor.service}</WrittenText>
        <Facts placement="pane" aria-label="Service" items={serviceItems} />
      </DetailRegion>
      <Region title="Risk"
        actions={onAssessRisk ? <Button label="Assess risk" variant="secondary" onClick={onAssessRisk} /> : undefined}>
        {vendor.risk?.inherentScores ? (
          <Facts placement="pane" aria-label="Risk" items={[
            { label: "Inherent risk", value: <VendorRiskText vendor={vendor} assessment="inherent" /> },
            { label: "Residual risk", value: <VendorRiskText vendor={vendor} assessment="residual" /> },
            { label: "Treatment", value: <VendorTreatmentText vendor={vendor} /> },
          ]} />
        ) : <Text color="secondary">Not assessed</Text>}
      </Region>
      {reachesSection(access, "manageVendors") && (
        <TransferAssessments key={vendor.id} vendor={vendor} access={access} onAccessChange={onAccessChange} />
      )}
      <Region title="Approval and contracts">
        <Facts placement="pane" aria-label="Approval and contracts" items={agreementItems} />
      </Region>
      {answers.length > 0 && (
        <Region title="Tier answers">
          <Facts placement="stack" aria-label="Tier answers" items={answers} />
        </Region>
      )}
      <VendorLinks vendor={vendor} />
      {vendor.catalogVendorId && <CatalogReference access={access} catalogVendorId={vendor.catalogVendorId} />}
    </ContentStack>
  );
}
