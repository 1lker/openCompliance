import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { documentSearch } from "../evidence-documents/route";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { hrefForViewSearch } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import {
  Actions,
  ContentStack,
  Facts,
  InlineRow,
  Page,
  PageHeaderMenu,
  Region,
  Rows,
  TabPanel,
  TightStack,
  type FactItem,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import { isHttpsLink, vendorMark } from "./catalog";
import { FindingRemediation } from "./FindingRemediation";
import { canReadReviewQuestions } from "./questionnaireRules";
import { buildVendorSearch, type VendorRoute, type VendorTab } from "./route";
import {
  dataSharedLabels,
  decisionLabels,
  dispositionLabels,
  processingRoleLabels,
  tierLabels,
  type Tiering,
  type Vendor,
  type VendorDetail,
  type VendorReview,
} from "./transport";
import type { Loaded } from "./useVendors";
import { ReviewDrawer, TierDrawer, type VendorTask } from "./VendorDrawers";
import { CertificateText, ReviewDue, VendorOwner, VendorStatusText } from "./VendorFacts";
import { History } from "./VendorHistory";
import { VendorQuestionnaireDrawer, type QuestionnaireReviewHandoff } from "./VendorQuestionnaireDrawer";

export type VendorCapabilities = {
  canManage: boolean;
  canApprove: boolean;
};

export function primaryTask(
  vendor: Vendor,
  { canManage, canApprove }: VendorCapabilities = { canManage: true, canApprove: true },
): VendorTask | null {
  if (vendor.status === "ended") return null;
  if (canManage) {
    if (!vendor.tier) return "tier";
    if (vendor.status === "proposed") return canApprove ? "approve" : null;
    if (vendor.status === "approved") return "use";
    return "review";
  }
  if (canApprove && vendor.status === "proposed") return "approve";
  return null;
}

export const primaryLabels: Partial<Record<VendorTask, string>> = {
  tier: "Answer tier questions",
  approve: "Approve",
  use: "Mark in use",
  review: "Record review",
};

export interface VendorRecordProps {
  route: VendorRoute;
  state: Loaded<VendorDetail>;
  access: WorkspaceAccess;
  overlays?: ReactNode;
  hasExternalOverlay?: boolean;
  onTask: (task: VendorTask) => void;
  onRetry: () => void;
  onSaved: (message: string) => void;
  onBack: () => void;
  onTab: (tab: VendorTab) => void;
  onAccessChange: (error?: ApiError) => void;
}

type QuestionnaireOverlay =
  | { kind: "questionnaire" }
  | { kind: "review"; handoff: QuestionnaireReviewHandoff }
  | { kind: "tier" };

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

export function VendorRecord({
  route, state, access, overlays, hasExternalOverlay, onTask, onRetry, onSaved, onBack, onTab, onAccessChange,
}: VendorRecordProps) {
  const heading = useRef<HTMLHeadingElement>(null);
  const questionnaireTriggerRef = useRef<HTMLButtonElement>(null);
  const tabBase = useId();
  const canManage = reachesSection(access, "manageVendors");
  const canApprove = reachesSection(access, "approveVendor");
  const [localOverlay, setLocalOverlay] = useState<QuestionnaireOverlay | null>(null);
  const externalOverlayOpen = hasExternalOverlay ?? Boolean(overlays);
  const detail = state.data;
  const vendorId = detail?.vendor.id;
  useRecordTitle(detail?.vendor.name);
  useEffect(() => { setLocalOverlay(null); }, [vendorId]);
  useEffect(() => { if (externalOverlayOpen) setLocalOverlay(null); }, [externalOverlayOpen]);
  // A link to a remediation item brings that item into view; the heading takes focus otherwise.
  const itemShown = !!route.item && !!detail?.reviews.some((review) =>
    review.findings.some((finding) => finding.remediation?.id === route.item));
  useEffect(() => { if (vendorId && !itemShown) heading.current?.focus(); }, [vendorId, itemShown]);
  const runTask = (task: VendorTask) => {
    setLocalOverlay(null);
    onTask(task);
  };
  const backHref = hrefForViewSearch(buildVendorSearch({ ...route, vendorId: null }));
  const crumbs = (
    <Breadcrumbs label="Vendor navigation">
      <BreadcrumbItem href={backHref}
        onClick={(event) => { event.preventDefault(); onBack(); }}>Vendors</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{detail?.vendor.name ?? "Vendor"}</BreadcrumbItem>
    </Breadcrumbs>
  );
  if (state.status === "missing") {
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          <EmptyState headingLevel={1} title="Vendor not found"
            description="It may not exist, or it may not be shared with you."
            actions={<Link href={backHref} hasUnderline>Back to vendors</Link>} />
        </ContentStack>
      </Page>
    );
  }
  if (!detail) {
    if (state.status === "loading") {
      return (
        <Page type="record" hideHeader overlays={overlays}>
          <ContentStack>
            {crumbs}
            <PageSkeleton kind="record" label="Loading vendor" />
          </ContentStack>
        </Page>
      );
    }
    return (
      <Page type="record" title="Vendor" breadcrumbs={crumbs} overlays={overlays}>
        <Banner status="error" role="alert" title="The vendor could not be loaded."
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
      </Page>
    );
  }
  const vendor = detail.vendor;
  const mark = vendorMark(vendor.catalogVendorId) ?? undefined;
  const primary = primaryTask(vendor, { canManage, canApprove });
  const canOpenQuestionnaire = canReadReviewQuestions(access) && vendor.tier !== null;
  const menu = canManage && vendor.status !== "ended" ? [
    { label: "Edit details", onClick: () => runTask("edit") },
    ...(primary !== "tier" ? [{ label: "Answer tier questions", onClick: () => runTask("tier") }] : []),
    ...(primary !== "review" && vendor.tier ? [{ label: "Record review", onClick: () => runTask("review") }] : []),
    { type: "divider" as const },
    { label: "Offboard", variant: "destructive" as const, onClick: () => runTask("offboard") },
  ] : [];
  const questionnaireButton = canOpenQuestionnaire ? (
    <Button
      ref={questionnaireTriggerRef}
      label="Review questionnaire"
      variant="secondary"
      onClick={(event) => {
        // WebKit does not focus a clicked button, and the drawer returns focus to what had it.
        event.currentTarget.focus();
        setLocalOverlay({ kind: "questionnaire" });
      }}
    />
  ) : null;
  const questionnaireFallbackRef = canOpenQuestionnaire ? questionnaireTriggerRef : heading;
  const headerMenu = menu.length > 0 ? <PageHeaderMenu label={`More actions for ${vendor.name}`} items={menu} /> : null;
  const secondaryActions = questionnaireButton && headerMenu ? (
    <Actions>
      {questionnaireButton}
      {headerMenu}
    </Actions>
  ) : (questionnaireButton ?? headerMenu ?? undefined);
  const questionnaireOverlay = (
    <>
      <OverlayPresence value={!externalOverlayOpen && localOverlay?.kind === "questionnaire"}>
        <VendorQuestionnaireDrawer
          access={access}
          vendor={vendor}
          todayUtc={todayUtc()}
          onClose={() => setLocalOverlay(null)}
          onContinueToReview={(handoff) => setLocalOverlay({ kind: "review", handoff })}
          onAnswerTier={() => setLocalOverlay({ kind: "tier" })}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>
      <OverlayPresence value={!externalOverlayOpen && localOverlay?.kind === "tier"}>
        <TierDrawer
          access={access}
          vendor={vendor}
          tiering={detail.tiering}
          returnFocusFallbackRef={questionnaireFallbackRef}
          onClose={() => setLocalOverlay(null)}
          onSaved={(message) => {
            setLocalOverlay(null);
            onSaved(message);
          }}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>
      <OverlayPresence value={!externalOverlayOpen && localOverlay?.kind === "review" ? localOverlay.handoff : null}>
        {(handoff) => (
          <ReviewDrawer
            access={access}
            vendor={vendor}
            rule={detail.tiering.tiers.find((rule) => rule.id === vendor.tier)}
            today={todayUtc()}
            initialQuestionnaire={handoff.questionnaire}
            initialFindings={handoff.findings}
            returnFocusFallbackRef={questionnaireFallbackRef}
            onClose={() => setLocalOverlay(null)}
            onSaved={(message) => {
              setLocalOverlay(null);
              if (route.tab !== "reviews") onTab("reviews");
              onSaved(message);
            }}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>
    </>
  );
  const tabId = (tab: VendorTab) => `${tabBase}-tab-${tab}`;
  const panelId = (tab: VendorTab) => `${tabBase}-panel-${tab}`;

  const summaryFacts = (
    <ContentStack as="section" aria-label="Vendor summary">
      <Facts
        placement="page"
        items={[
          { label: "Status", value: <VendorStatusText status={vendor.status} /> },
          { label: "Owner", value: <VendorOwner vendor={vendor} /> },
          { label: "Tier", value: <Text>{vendor.tier ? tierLabels[vendor.tier] : "No tier"}</Text> },
          { label: "Next review", value: <ReviewDue vendor={vendor} /> },
          { label: "Certificate", value: <CertificateText vendor={vendor} /> },
        ]}
      />
    </ContentStack>
  );

  const tabs = (
    <TabList role="tablist" value={route.tab} onChange={(value) => onTab(value as VendorTab)} aria-label="Vendor sections">
      <Tab id={tabId("reviews")} panelId={panelId("reviews")} value="reviews" label="Reviews"
        endContent={<Text type="supporting">{detail.reviews.length}</Text>} />
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label="Details" />
      <Tab id={tabId("history")} panelId={panelId("history")} value="history" label="History" />
    </TabList>
  );

  const notice = state.status === "failed" ? (
    <Banner status="error" role="alert" title="The vendor could not be refreshed." description="Showing the last loaded record."
      endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
  ) : undefined;

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title={vendor.name}
      mark={mark}
      description={vendor.service}
      headingRef={heading}
      primaryAction={primary ? <Button label={primaryLabels[primary] ?? ""} variant="primary" onClick={() => runTask(primary)} /> : undefined}
      secondaryActions={secondaryActions}
      tabs={tabs}
      facts={summaryFacts}
      notice={notice}
      overlays={overlays ? <>{overlays}{questionnaireOverlay}</> : questionnaireOverlay}
    >
      <TabPanel id={panelId(route.tab)} aria-labelledby={tabId(route.tab)}>
        {route.tab === "reviews" && (
          <Reviews detail={detail} access={access} item={route.item} onRecord={() => runTask(vendor.tier ? "review" : "tier")}
            onSaved={onSaved} onAccessChange={onAccessChange} />
        )}
        {route.tab === "details" && <Details vendor={vendor} tiering={detail.tiering} />}
        {route.tab === "history" && (
          <History key={`${vendor.id}:${vendor.revision}`} vendorId={vendor.id} revisions={detail.revisions}
            nextBefore={detail.revisionsNextBefore} tiering={detail.tiering} onAccessChange={onAccessChange} />
        )}
      </TabPanel>
    </Page>
  );
}

function Reviews({ detail, access, item, onRecord, onSaved, onAccessChange }: {
  detail: VendorDetail;
  access: WorkspaceAccess;
  item: string | null;
  onRecord: () => void;
  onSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const canManage = reachesSection(access, "manageVendors");
  if (detail.reviews.length === 0) {
    const ended = detail.vendor.status === "ended";
    const description = ended
      ? "No reviews were recorded before this vendor was offboarded."
      : detail.vendor.tier
        ? "A review records what was examined, the findings and the decision."
        : canManage
          ? "Answer the tier questions first; the tier sets what a review must examine."
          : "Tier questions have not been answered yet.";
    return (
      <EmptyState headingLevel={2} title={ended ? "No reviews recorded" : "No reviews yet"}
        description={description}
        actions={canManage && !ended
          ? <Button label={detail.vendor.tier ? "Record review" : "Answer questions"} variant="secondary" onClick={onRecord} /> : undefined} />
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
  const examined = [
    review.report && { label: "Report", document: review.report },
    review.questionnaire && { label: "Questionnaire", document: review.questionnaire },
  ].filter((entry): entry is { label: string; document: NonNullable<VendorReview["report"]> } => Boolean(entry));
  return (
    <ListItem
      label={(
        <InlineRow>
          <Heading level={2}>Review of <DateText value={review.reviewedOn} /></Heading>
          <Text type="supporting" color="secondary">{decisionLabels[review.decision]}</Text>
        </InlineRow>
      )}
      description={(
        <ContentStack>
          <Person person={review.reviewer} secondary="Reviewer" inline />
          {examined.map(({ label, document }) => (
            <Text key={label} dir="auto">
              {label}:{" "}
              {opensDocuments ? (
                <Link href={hrefForViewSearch(documentSearch(document.documentId))} type="inherit" hasUnderline>
                  {document.title}, version {document.version}
                </Link>
              ) : (
                `${document.title}, version ${document.version}`
              )}
              {document.uploadedThrough && <> · Uploaded<ThroughApiToken name={document.uploadedThrough} /></>}
            </Text>
          ))}
          {review.certificate && (
            <Text dir="auto">
              Certificate: {review.certificate.name}, expires <DateText value={review.certificate.expiresOn} />
              {review.certificate.document && (
                <>
                  {" · "}
                  {opensDocuments ? (
                    <Link href={hrefForViewSearch(documentSearch(review.certificate.document.documentId))} type="inherit" hasUnderline>
                      {review.certificate.document.title}, version {review.certificate.document.version}
                    </Link>
                  ) : (
                    `${review.certificate.document.title}, version ${review.certificate.document.version}`
                  )}
                  {review.certificate.document.uploadedThrough && (
                    <> · Uploaded<ThroughApiToken name={review.certificate.document.uploadedThrough} /></>
                  )}
                </>
              )}
            </Text>
          )}
          {review.documentsNotShared > 0 && (
            <Text color="secondary">
              {review.documentsNotShared === 1 ? "1 examined document is" : `${review.documentsNotShared} examined documents are`} not
              shared with your engagement.
            </Text>
          )}
          {examined.length === 0 && !review.certificate && review.documentsNotShared === 0
            && <Text color="secondary">Nothing examined was recorded.</Text>}
          {review.decisionNotes && <Text>{review.decisionNotes}</Text>}
          {review.findings.length > 0 && (
            <ContentStack>
              <Heading level={3}>Findings</Heading>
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
  const items = links.map(([label, href]) => <Link key={label} href={href} isExternalLink hasUnderline>{label}</Link>);
  return (
    <Region title="Links" headingId={id}>
      {items.length === 0
        ? <Text color="secondary">None recorded</Text>
        : narrow ? <TightStack>{items}</TightStack> : <InlineRow>{items}</InlineRow>}
    </Region>
  );
}

function Details({ vendor, tiering }: { vendor: Vendor; tiering: Tiering }) {
  const answers = tiering.questions.map((question) => {
    const answer = question.options.find((option) => option.id === vendor.tierAnswers?.[question.id]);
    return { label: question.text, value: answer?.label ?? "Not answered" };
  });
  const items: FactItem[] = [
    { label: "Data shared", value: dataSharedLabels[vendor.dataShared] },
    { label: "Processing role", value: processingRoleLabels[vendor.processingRole] },
    { label: "Country", value: vendor.country },
    { label: "Legal entity", value: vendor.legalEntity ?? "Not recorded" },
    {
      label: "Contract",
      value: vendor.contractReference && vendor.contractSignedOn
        ? <>{vendor.contractReference}, signed <DateText value={vendor.contractSignedOn} /></>
        : "No contract recorded",
    },
    {
      label: "Data processing agreement",
      value: vendor.dpaReference && vendor.dpaSignedOn
        ? <>{vendor.dpaReference}, signed <DateText value={vendor.dpaSignedOn} /></>
        : vendor.dpaExemptionReason ? `None: ${vendor.dpaExemptionReason}` : "No agreement recorded",
    },
    ...answers,
    {
      label: "Approval",
      value: vendor.approvedOn && vendor.approvedBy ? (
        <TightStack>
          <Person person={vendor.approvedBy} secondary="Approver" inline />
          <Text>Approved <DateText value={vendor.approvedOn} />{vendor.approvalConditions ? `: ${vendor.approvalConditions}` : ""}</Text>
        </TightStack>
      ) : "Not approved yet",
    },
    ...(vendor.endedOn && vendor.dataDisposition
      ? [{
        label: "Offboarding",
        value: <>Ended <DateText value={vendor.endedOn} /> · {dispositionLabels[vendor.dataDisposition]}: {vendor.dispositionConfirmation}</>,
      }]
      : []),
  ];
  return (
    <>
      <Facts placement="stack" items={items} />
      <VendorLinks vendor={vendor} />
    </>
  );
}
