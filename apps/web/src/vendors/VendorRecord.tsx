import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, type ReactNode } from "react";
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
  PageFailure,
  PageHeaderMenu,
  Region,
  Rows,
  TabPanel,
  TightStack,
  type FactItem,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { OwnerField } from "../ui/people/OwnerField";
import { Person } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { meets, reachesSection, READ_VENDOR_CATALOG_REQUIRES } from "../workspace-session/capabilities";
import { isHttpsLink, vendorMark } from "./catalog";
import { CatalogFacts } from "./CatalogFacts";
import { FindingRemediation } from "./FindingRemediation";
import { catalogQuery } from "./queries";
import { canReadReviewQuestions } from "./questionnaireRules";
import { buildVendorSearch, vendorQuestionnaireHref, type VendorRoute, type VendorTab } from "./route";
import {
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
import { applicableTierQuestions, type VendorTask } from "./VendorDrawers";
import { CertificateText, ReviewDue, VendorStatusText } from "./VendorFacts";
import { History } from "./VendorHistory";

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

/** A vendor whose data shared leaves no tier question to ask has its tier set, not answered. */
export function tierActionLabel(vendor: Vendor, tiering: Tiering): string {
  return applicableTierQuestions(vendor, tiering).length === 0 ? "Set tier" : primaryLabels.tier ?? "";
}

export function primaryLabel(task: VendorTask, vendor: Vendor, tiering: Tiering): string {
  return task === "tier" ? tierActionLabel(vendor, tiering) : primaryLabels[task] ?? "";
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
  const tabBase = useId();
  const canManage = reachesSection(access, "manageVendors");
  const canApprove = reachesSection(access, "approveVendor");
  const detail = state.data;
  const vendorId = detail?.vendor.id;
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
      breadcrumbSuffix={host?.breadcrumbSuffix}
    />
  );
  if (state.status === "missing") {
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {resolvedCrumbs}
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
  const canOpenQuestionnaire = canReadReviewQuestions(access) && vendor.tier !== null && vendor.status !== "ended";
  const menu = canManage
    ? vendor.status === "ended"
      ? [{ label: "Reopen vendor", onClick: () => runTask("reopen") }]
      : [
        { label: "Edit details", onClick: () => runTask("edit") },
        ...(primary !== "tier" ? [{ label: tierActionLabel(vendor, detail.tiering), onClick: () => runTask("tier") }] : []),
        ...(primary !== "review" && vendor.tier ? [{ label: "Record review", onClick: () => runTask("review") }] : []),
        { type: "divider" as const },
        { label: "Offboard", variant: "destructive" as const, onClick: () => runTask("offboard") },
      ]
    : [];
  const questionnaireLink = canOpenQuestionnaire ? (
    <Button
      label="Review questionnaire"
      variant="secondary"
      href={vendorQuestionnaireHref(route, vendor.id)}
    />
  ) : null;
  const headerMenu = menu.length > 0 ? <PageHeaderMenu label={`More actions for ${vendor.name}`} items={menu} /> : null;
  const secondaryActions = questionnaireLink && headerMenu ? (
    <Actions>
      {questionnaireLink}
      {headerMenu}
    </Actions>
  ) : (questionnaireLink ?? headerMenu ?? undefined);
  const tabId = (tab: VendorTab) => `${tabBase}-tab-${tab}`;
  const panelId = (tab: VendorTab) => `${tabBase}-panel-${tab}`;

  const summaryFacts = (
    <ContentStack as="section" aria-label="Vendor summary">
      <Facts
        placement="page"
        items={[
          { label: "Status", value: <VendorStatusText status={vendor.status} /> },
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
      description={vendor.service}
      headingRef={heading}
      primaryAction={primary ? <Button label={primaryLabel(primary, vendor, detail.tiering)} variant="primary" onClick={() => runTask(primary)} /> : undefined}
      secondaryActions={secondaryActions}
      tabs={tabs}
      facts={summaryFacts}
      notice={notice}
      overlays={overlays}
    >
      <TabPanel id={panelId(route.tab)} aria-labelledby={tabId(route.tab)}>
        {route.tab === "reviews" && (
          <Reviews
            detail={detail}
            access={access}
            primary={primary}
            canOpenQuestionnaire={canOpenQuestionnaire}
            item={route.item}
            onRecord={() => runTask(vendor.tier ? "review" : "tier")}
            onSaved={onSaved}
            onAccessChange={onAccessChange}
          />
        )}
        {route.tab === "details" && <Details access={access} vendor={vendor} tiering={detail.tiering} />}
        {route.tab === "history" && (
          <History key={`${vendor.id}:${vendor.revision}`} vendorId={vendor.id} revisions={detail.revisions}
            nextBefore={detail.revisionsNextBefore} tiering={detail.tiering} onAccessChange={onAccessChange} />
        )}
      </TabPanel>
    </Page>
  );
}

function Reviews({ detail, access, primary, canOpenQuestionnaire, item, onRecord, onSaved, onAccessChange }: {
  detail: VendorDetail;
  access: WorkspaceAccess;
  primary: VendorTask | null;
  canOpenQuestionnaire: boolean;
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
        ? canOpenQuestionnaire && primary === "review"
          ? "Work through the review questionnaire first, or record a review directly when you already have a report or certificate."
          : "A review records what was examined, the findings, and the decision."
        : canManage
          ? "Answer the tier questions first; the tier sets what a review must examine."
          : "Tier questions have not been answered yet.";
    const action = !canManage || ended
      ? undefined
      : !detail.vendor.tier
        ? (primary === "tier" ? undefined : <Button label={tierActionLabel(detail.vendor, detail.tiering)} variant="secondary" onClick={onRecord} />)
        : primary === "review"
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
  const examined = [
    review.report && { label: "Report", document: review.report },
    review.questionnaire && { label: "Questionnaire", document: review.questionnaire },
  ].filter((entry): entry is { label: string; document: NonNullable<VendorReview["report"]> } => Boolean(entry));
  const inAppAnswers = review.questionnaireAnswerCount ?? 0;
  return (
    <ListItem
      label={(
        <InlineRow>
          <Heading level={3} accessibilityLevel={2}>Review of <DateText value={review.reviewedOn} /></Heading>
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
          {inAppAnswers > 0 && (
            <Text>
              Questionnaire: {inAppAnswers} {inAppAnswers === 1 ? "answer" : "answers"} recorded in app
            </Text>
          )}
          {review.certificate && (
            <Text dir="auto">
              Certificate: {review.certificate.name}, expires <DateText value={review.certificate.expiresOn} />
              {review.certificate.document ? (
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
              ) : (
                <Text as="span" type="supporting" color="secondary"> · No document</Text>
              )}
            </Text>
          )}
          {review.documentsNotShared > 0 && (
            <Text color="secondary">
              {review.documentsNotShared === 1 ? "1 examined document is" : `${review.documentsNotShared} examined documents are`} not
              shared with your engagement.
            </Text>
          )}
          {examined.length === 0 && inAppAnswers === 0 && !review.certificate && review.documentsNotShared === 0
            && <Text color="secondary">Nothing examined was recorded.</Text>}
          {review.decisionNotes && <Text>{review.decisionNotes}</Text>}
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
  const items = links.map(([label, href]) => <Link key={label} href={href} isExternalLink hasUnderline>{label}</Link>);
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

function Details({ access, vendor, tiering }: { access: WorkspaceAccess; vendor: Vendor; tiering: Tiering }) {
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
  const shortItems: FactItem[] = [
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
  ];
  const longItems: FactItem[] = [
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
    <ContentStack>
      <Facts placement="pane" items={shortItems} />
      <Facts placement="stack" items={longItems} />
      <VendorLinks vendor={vendor} />
      {vendor.catalogVendorId && <CatalogReference access={access} catalogVendorId={vendor.catalogVendorId} />}
    </ContentStack>
  );
}
