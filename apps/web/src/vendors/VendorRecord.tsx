import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, useRef } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { documentSearch } from "../evidence-documents/route";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { PageHeader } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { reachesSection } from "../workspace-session/capabilities";
import { isHttpsLink } from "./catalog";
import { FindingRemediation } from "./FindingRemediation";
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
import type { VendorTask } from "./VendorDrawers";
import { CertificateText, ReviewDue, VendorOwner, VendorStatusText } from "./VendorFacts";
import { History } from "./VendorHistory";

export function primaryTask(vendor: Vendor): VendorTask | null {
  if (vendor.status === "ended") return null;
  if (!vendor.tier) return "tier";
  if (vendor.status === "proposed") return "approve";
  if (vendor.status === "approved") return "use";
  return "review";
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
  onTask: (task: VendorTask) => void;
  onRetry: () => void;
  onSaved: (message: string) => void;
  onBack: () => void;
  onTab: (tab: VendorTab) => void;
  onAccessChange: (error?: ApiError) => void;
}

export function VendorRecord({
  route, state, access, onTask, onRetry, onSaved, onBack, onTab, onAccessChange,
}: VendorRecordProps) {
  const heading = useRef<HTMLHeadingElement>(null);
  const narrow = useIsNarrow();
  const tabBase = useId();
  const operator = access.role === "operator";
  const detail = state.data;
  const vendorId = detail?.vendor.id;
  useRecordTitle(detail?.vendor.name);
  // A link to a remediation item brings that item into view; the heading takes focus otherwise.
  const itemShown = !!route.item && !!detail?.reviews.some((review) =>
    review.findings.some((finding) => finding.remediation?.id === route.item));
  useEffect(() => { if (vendorId && !itemShown) heading.current?.focus(); }, [vendorId, itemShown]);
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
      <VStack gap={4}>
        {crumbs}
        <EmptyState headingLevel={1} title="Vendor not found"
          description="It may not exist, or it may not be shared with you."
          actions={<Link href={backHref} hasUnderline>Back to vendors</Link>} />
      </VStack>
    );
  }
  if (!detail) {
    return (
      <VStack gap={4} aria-busy="true" aria-label="Loading vendor">
        {crumbs}
        {state.status === "loading" ? (
          <>
            <Skeleton height="var(--spacing-10)" width="40%" />
            <Panel>
              <HStack gap={6} wrap="wrap">
                {[0, 1, 2, 3, 4].map((index) => (
                  <VStack key={index} gap={1}>
                    <Skeleton height="var(--spacing-3)" width="var(--spacing-10)" />
                    <Skeleton height="var(--spacing-4)" width="var(--spacing-12)" />
                  </VStack>
                ))}
              </HStack>
            </Panel>
            <VStack gap={2}>
              <Skeleton height="var(--spacing-5)" width="30%" />
              <Skeleton height="var(--spacing-4)" width="60%" />
              <Skeleton height="var(--spacing-4)" width="45%" />
            </VStack>
          </>
        ) : (
          <Banner status="error" role="alert" title="The vendor could not be loaded."
            endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
        )}
      </VStack>
    );
  }
  const vendor = detail.vendor;
  const primary = operator ? primaryTask(vendor) : null;
  const menu = operator && vendor.status !== "ended" ? [
    { label: "Edit details", onClick: () => onTask("edit") },
    ...(primary !== "tier" ? [{ label: "Answer tier questions", onClick: () => onTask("tier") }] : []),
    ...(primary !== "review" && vendor.tier ? [{ label: "Record review", onClick: () => onTask("review") }] : []),
    { type: "divider" as const },
    { label: "Offboard", variant: "destructive" as const, onClick: () => onTask("offboard") },
  ] : [];
  const tabId = (tab: VendorTab) => `${tabBase}-tab-${tab}`;
  const panelId = (tab: VendorTab) => `${tabBase}-panel-${tab}`;
  return (
    <VStack gap={4}>
      {crumbs}
      <PageHeader title={vendor.name} description={vendor.service} headingRef={heading}
        primaryAction={primary ? <Button label={primaryLabels[primary] ?? ""} variant="primary" onClick={() => onTask(primary)} /> : undefined}
        secondaryActions={menu.length > 0 ? <MoreMenu label={`More actions for ${vendor.name}`} size="lg" alignment="end" items={menu} /> : undefined} />
      {state.status === "failed" && (
        <Banner status="error" role="alert" title="The vendor could not be refreshed." description="Showing the last loaded record."
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
      )}
      <VStack as="section" aria-label="Vendor summary">
        <Panel>
          <MetadataList
            orientation={narrow ? "vertical" : "horizontal"}
            label={narrow ? { position: "top" } : undefined}
          >
            <MetadataListItem label="Status"><VendorStatusText status={vendor.status} /></MetadataListItem>
            <MetadataListItem label="Owner"><VendorOwner vendor={vendor} /></MetadataListItem>
            <MetadataListItem label="Tier"><Text>{vendor.tier ? tierLabels[vendor.tier] : "No tier"}</Text></MetadataListItem>
            <MetadataListItem label="Next review"><ReviewDue vendor={vendor} /></MetadataListItem>
            <MetadataListItem label="Certificate"><CertificateText vendor={vendor} /></MetadataListItem>
          </MetadataList>
        </Panel>
      </VStack>
      <VStack gap={3}>
        <TabList role="tablist" value={route.tab} onChange={(value) => onTab(value as VendorTab)} hasDivider aria-label="Vendor sections">
          <Tab id={tabId("reviews")} panelId={panelId("reviews")} value="reviews" label="Reviews"
            endContent={<Text type="supporting">{detail.reviews.length}</Text>} />
          <Tab id={tabId("details")} panelId={panelId("details")} value="details" label="Details" />
          <Tab id={tabId("history")} panelId={panelId("history")} value="history" label="History" />
        </TabList>
        <div id={panelId("reviews")} role="tabpanel" aria-labelledby={tabId("reviews")} hidden={route.tab !== "reviews"}>
          {route.tab === "reviews" && (
            <Reviews detail={detail} access={access} item={route.item} onRecord={() => onTask(vendor.tier ? "review" : "tier")}
              onSaved={onSaved} onAccessChange={onAccessChange} />
          )}
        </div>
        <div id={panelId("details")} role="tabpanel" aria-labelledby={tabId("details")} hidden={route.tab !== "details"}>
          {route.tab === "details" && <Details vendor={vendor} tiering={detail.tiering} />}
        </div>
        <div id={panelId("history")} role="tabpanel" aria-labelledby={tabId("history")} hidden={route.tab !== "history"}>
          {route.tab === "history" && (
            <History key={`${vendor.id}:${vendor.revision}`} vendorId={vendor.id} revisions={detail.revisions}
              nextBefore={detail.revisionsNextBefore} tiering={detail.tiering} onAccessChange={onAccessChange} />
          )}
        </div>
      </VStack>
    </VStack>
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
  const operator = access.role === "operator";
  if (detail.reviews.length === 0) {
    const ended = detail.vendor.status === "ended";
    const description = ended
      ? "No reviews were recorded before this vendor was offboarded."
      : detail.vendor.tier
        ? "A review records what was examined, the findings and the decision."
        : "Answer the tier questions first; the tier sets what a review must examine.";
    return (
      <EmptyState headingLevel={2} title={ended ? "No reviews recorded" : "No reviews yet"}
        description={description}
        actions={operator && !ended
          ? <Button label={detail.vendor.tier ? "Record review" : "Answer questions"} variant="secondary" onClick={onRecord} /> : undefined} />
    );
  }
  return (
    <List aria-label="Reviews" hasDividers edge="flush">
      {detail.reviews.map((review) => (
        <ReviewItem key={review.id} review={review} access={access} item={item} onSaved={onSaved}
          onAccessChange={onAccessChange} />
      ))}
    </List>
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
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Heading level={2}>Review of <DateText value={review.reviewedOn} /></Heading>
          <Text type="supporting" color="secondary">{decisionLabels[review.decision]}</Text>
        </HStack>
      )}
      description={(
        <VStack gap={2}>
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
            <VStack gap={2}>
              <Heading level={3}>Findings</Heading>
              {review.findings.map((finding) => (
                <FindingRemediation key={finding.id} finding={finding} access={access} linked={item}
                  onSaved={onSaved} onAccessChange={onAccessChange} />
              ))}
            </VStack>
          )}
        </VStack>
      )} />
  );
}

/**
 * The vendor's own pages the register keeps, each named for what it is. Only an https address is offered as a link:
 * the register's server takes no other, and a value that got into the data some other way is not a page to open.
 * Narrow, every link has a full touch height, so the links stack one to a line instead of wrapping with a wide gap.
 */
function VendorLinks({ vendor, narrow }: { vendor: Vendor; narrow: boolean }) {
  const id = useId();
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
        : narrow ? <VStack gap={0} align="start">{items}</VStack> : <HStack gap={4} wrap="wrap">{items}</HStack>}
    </Region>
  );
}

function Details({ vendor, tiering }: { vendor: Vendor; tiering: Tiering }) {
  // Narrow, a label beside its value leaves the value too little room: the label goes above it.
  const narrow = useIsNarrow();
  const answers = tiering.questions.map((question) => {
    const answer = question.options.find((option) => option.id === vendor.tierAnswers?.[question.id]);
    return { question: question.text, answer: answer?.label ?? "Not answered" };
  });
  return (
    <VStack gap={8}>
      <MetadataList label={narrow ? { position: "top" } : undefined}>
        <MetadataListItem label="Data shared">{dataSharedLabels[vendor.dataShared]}</MetadataListItem>
        <MetadataListItem label="Processing role">{processingRoleLabels[vendor.processingRole]}</MetadataListItem>
        <MetadataListItem label="Country">{vendor.country}</MetadataListItem>
        <MetadataListItem label="Legal entity">{vendor.legalEntity ?? "Not recorded"}</MetadataListItem>
        <MetadataListItem label="Contract">
          {vendor.contractReference && vendor.contractSignedOn
            ? <>{vendor.contractReference}, signed <DateText value={vendor.contractSignedOn} /></> : "No contract recorded"}
        </MetadataListItem>
        <MetadataListItem label="Data processing agreement">
          {vendor.dpaReference && vendor.dpaSignedOn
            ? <>{vendor.dpaReference}, signed <DateText value={vendor.dpaSignedOn} /></>
            : vendor.dpaExemptionReason ? `None: ${vendor.dpaExemptionReason}` : "No agreement recorded"}
        </MetadataListItem>
        {answers.map((item) => <MetadataListItem key={item.question} label={item.question}>{item.answer}</MetadataListItem>)}
        <MetadataListItem label="Approval">
          {vendor.approvedOn && vendor.approvedBy ? (
            <VStack gap={1}>
              <Person person={vendor.approvedBy} secondary="Approver" inline />
              <Text>Approved <DateText value={vendor.approvedOn} />{vendor.approvalConditions ? `: ${vendor.approvalConditions}` : ""}</Text>
            </VStack>
          ) : "Not approved yet"}
        </MetadataListItem>
        {vendor.endedOn && vendor.dataDisposition && (
          <MetadataListItem label="Offboarding">
            Ended <DateText value={vendor.endedOn} /> · {dispositionLabels[vendor.dataDisposition]}: {vendor.dispositionConfirmation}
          </MetadataListItem>
        )}
      </MetadataList>
      <VendorLinks vendor={vendor} narrow={narrow} />
    </VStack>
  );
}
