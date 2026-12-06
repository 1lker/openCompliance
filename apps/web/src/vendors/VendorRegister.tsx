import { Banner } from "@astryxdesign/core/Banner";
import { Card } from "@astryxdesign/core/Card";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { PageHeader } from "../ui/PageHeader";
import { personInSentence } from "../program-scope/ScopeRecords";
import { Person } from "../ui/Person";
import { isHttpsLink } from "./catalog";
import { buildVendorSearch, parseVendorRoute, type VendorRoute, type VendorTab } from "./route";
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
import { useVendors } from "./useVendors";
import {
  ApproveDrawer,
  OffboardDrawer,
  ReviewDrawer,
  StartUseDrawer,
  TierDrawer,
  VendorFormDrawer,
  type VendorTask,
} from "./VendorDrawers";
import { FindingRemediation } from "./FindingRemediation";
import { CertificateText, ReviewDue, VendorOwner, VendorStatusText } from "./VendorFacts";
import { History } from "./VendorHistory";
import { useActionToast } from "../ui/feedback";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { useRecordTitle } from "../ui/documentTitle";

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

export default function VendorRegister({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = useMemo(() => parseVendorRoute(search), [search]);
  const vm = useVendors(route, onAccessChange);
  const [task, setTask] = useState<VendorTask | null>(null);
  const toast = useActionToast();
  const operator = access.role === "operator";
  const navigate = (next: Partial<VendorRoute>, replace = false) =>
    onNavigateSearch(buildVendorSearch({ ...route, ...next }), { replace });
  const detail = route.vendorId !== null ? vm.detail.data : null;

  function saved(message: string, vendorId?: string) {
    setTask(null);
    toast.done(message);
    if (vendorId && vendorId !== route.vendorId) navigate({ vendorId, tab: "reviews" });
    else vm.reload();
  }

  const drawer = task && (() => {
    const props = { access, onClose: () => setTask(null), onAccessChange };
    if (task === "add") {
      return (
        <VendorFormDrawer {...props} vendor={null} onSaved={(id, message) => saved(message, id)}
          onOpenExisting={(existing) => saved(`${existing.name} is already in the register.`, existing.id)} />
      );
    }
    if (!detail) return null;
    const vendor = detail.vendor;
    const done = (message: string) => saved(message);
    switch (task) {
      case "edit": return <VendorFormDrawer {...props} vendor={vendor} onSaved={(_, message) => done(message)} />;
      case "tier": return <TierDrawer {...props} vendor={vendor} tiering={detail.tiering} onSaved={done} />;
      case "approve": return <ApproveDrawer {...props} vendor={vendor} today={todayUtc()} onSaved={done} />;
      case "use": return <StartUseDrawer {...props} vendor={vendor} onSaved={done} />;
      case "review": return (
        <ReviewDrawer {...props} vendor={vendor} rule={detail.tiering.tiers.find((rule) => rule.id === vendor.tier)}
          today={todayUtc()} onSaved={done} />
      );
      case "offboard": return <OffboardDrawer {...props} vendor={vendor} today={todayUtc()} onSaved={done} />;
      default: return null;
    }
  })();

  // Any vendor link opens the record, so one that names no vendor says so instead of showing the list.
  if (route.vendorId !== null) {
    return (
      <SizeProvider value="lg">
        <VendorRecord route={route} state={vm.detail} access={access} onTask={setTask} onRetry={vm.reload}
          onSaved={(message) => saved(message)}
          onBack={() => navigate({ vendorId: null })} onTab={(tab) => navigate({ tab }, true)}
          onAccessChange={onAccessChange} />
        {drawer}
      </SizeProvider>
    );
  }
  return (
    <SizeProvider value="lg">
      <VendorList route={route} state={vm.page} operator={operator} onRetry={vm.reload}
        loadingMore={vm.loadingMore} onMore={vm.more}
        onOpen={(vendorId) => navigate({ vendorId, tab: "reviews" })}
        onAdd={() => setTask("add")} onRoute={(next) => navigate(next, true)} />
      {drawer}
    </SizeProvider>
  );
}

function VendorList({ route, state, operator, loadingMore, onRetry, onMore, onOpen, onAdd, onRoute }: {
  route: VendorRoute;
  state: ReturnType<typeof useVendors>["page"];
  operator: boolean;
  loadingMore: boolean;
  onRetry: () => void;
  onMore: () => void;
  onOpen: (vendorId: string) => void;
  onAdd: () => void;
  onRoute: (next: Partial<VendorRoute>) => void;
}) {
  const narrow = useIsNarrow();
  const page = state.data;
  const vendors = page?.vendors ?? [];
  const noun = route.view === "subprocessors" ? "subprocessors" : "vendors";
  const columns: TableColumn<Vendor>[] = narrow ? [{
    key: "vendor", header: "Vendor", width: proportional(1),
    renderCell: (vendor) => (
      <VStack gap={1}>
        <Link href={workspaceHref("vendors", { vendor: vendor.id })}
          onClick={(event) => { event.preventDefault(); onOpen(vendor.id); }}>{vendor.name}</Link>
        <Text type="supporting">{[personInSentence(vendor.owner), vendor.tier ? `${tierLabels[vendor.tier]} tier` : "No tier"].join(" · ")}</Text>
        <VendorStatusText status={vendor.status} />
        <ReviewDue vendor={vendor} prefix="Next review" />
      </VStack>
    ),
  }] : [
    {
      key: "vendor", header: "Vendor", width: proportional(2, { minWidth: 200 }),
      renderCell: (vendor) => (
        <VStack gap={0.5}>
          <Link href={workspaceHref("vendors", { vendor: vendor.id })}
            onClick={(event) => { event.preventDefault(); onOpen(vendor.id); }}>{vendor.name}</Link>
          <Text type="supporting" color="secondary">{vendor.service}</Text>
        </VStack>
      ),
    },
    { key: "owner", header: "Owner", width: proportional(1, { minWidth: 150 }), renderCell: (vendor) => <VendorOwner vendor={vendor} /> },
    { key: "status", header: "Status", width: pixel(130), renderCell: (vendor) => <VendorStatusText status={vendor.status} /> },
    { key: "tier", header: "Tier", width: pixel(90), renderCell: (vendor) => <Text>{vendor.tier ? tierLabels[vendor.tier] : "No tier"}</Text> },
    { key: "review", header: "Next review", width: proportional(1, { minWidth: 170 }), renderCell: (vendor) => <ReviewDue vendor={vendor} /> },
    { key: "certificate", header: "Certificate", width: proportional(1, { minWidth: 160 }), renderCell: (vendor) => <CertificateText vendor={vendor} /> },
  ];
  return (
    <VStack gap={4}>
      <PageHeader title="Vendors"
        description="The vendors the organisation depends on, how critical each one is, and when each review is due."
        primaryAction={operator ? <Button id="add-vendor" label="Add vendor" variant="primary" onClick={onAdd} /> : undefined} />
      <TabList value={route.view} onChange={(value) => onRoute({ view: value === "subprocessors" ? "subprocessors" : "all" })}
        hasDivider aria-label="Vendor lists">
        <Tab value="all" label="All vendors" />
        <Tab value="subprocessors" label="Subprocessors" />
      </TabList>
      <HStack gap={3} vAlign="end" wrap="wrap">
        <TextInput label="Search vendors" isLabelHidden placeholder="Search by name" type="search"
          value={route.search} onChange={(value) => onRoute({ search: value })} width="min(100%, 20rem)" />
        <Text type="supporting" color="secondary" role="status">
          {page ? `${vendors.length} of ${page.total} ${noun} · newest first` : "Loading vendors"}
        </Text>
      </HStack>
      {route.view === "subprocessors" && (
        <Text type="supporting" color="secondary">Vendors marked as subprocessors that are in use, for publication and the records of processing.</Text>
      )}
      {state.status === "failed" && (
        <Banner status="error" role="alert" title="Vendors could not be loaded."
          description={page ? "Showing the last loaded list." : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
      )}
      {!page && state.status === "loading" ? (
        <VStack gap={2} aria-busy="true" aria-label="Loading vendors">
          {[0, 1, 2].map((row) => <Skeleton key={row} height={44} />)}
        </VStack>
      ) : vendors.length > 0 ? (
        <VStack gap={3}>
          <Table aria-label={route.view === "subprocessors" ? "Subprocessors" : "Vendors"} data={vendors} idKey="id"
            density="compact" verticalAlign="top" columns={columns} />
          {page?.nextBefore && (
            <HStack><Button label="Show more" variant="secondary" isLoading={loadingMore} onClick={onMore} /></HStack>
          )}
        </VStack>
      ) : page && route.search ? (
        <EmptyState title={`No ${noun} match`} headingLevel={2}
          actions={<Button label="Clear filters" variant="secondary" onClick={() => onRoute({ search: "" })} />} />
      ) : page && (
        <EmptyState headingLevel={2}
          title={route.view === "subprocessors" ? "No subprocessors in use" : "No vendors yet"}
          description={route.view === "subprocessors"
            ? "Vendors marked as subprocessors appear here once they are in use."
            : operator ? "Add the vendors the organisation depends on." : "Vendors selected in your audit engagements appear here."}
          actions={operator && route.view === "all" ? <Button label="Add vendor" variant="secondary" onClick={onAdd} /> : undefined} />
      )}
    </VStack>
  );
}

function primaryTask(vendor: Vendor): VendorTask | null {
  if (vendor.status === "ended") return null;
  if (!vendor.tier) return "tier";
  if (vendor.status === "proposed") return "approve";
  if (vendor.status === "approved") return "use";
  return "review";
}

const primaryLabels: Partial<Record<VendorTask, string>> = {
  tier: "Answer tier questions",
  approve: "Approve",
  use: "Mark in use",
  review: "Record review",
};

function VendorRecord({ route, state, access, onTask, onRetry, onSaved, onBack, onTab, onAccessChange }: {
  route: VendorRoute;
  state: ReturnType<typeof useVendors>["detail"];
  access: WorkspaceAccess;
  onTask: (task: VendorTask) => void;
  onRetry: () => void;
  onSaved: (message: string) => void;
  onBack: () => void;
  onTab: (tab: VendorTab) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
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
            <Skeleton height={40} width="40%" />
            <Skeleton height={88} />
            <Skeleton height={200} />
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
      <Card padding={4}>
        <MetadataList orientation="horizontal" columns="multi">
          <MetadataListItem label="Status"><VendorStatusText status={vendor.status} /></MetadataListItem>
          <MetadataListItem label="Owner"><VendorOwner vendor={vendor} /></MetadataListItem>
          <MetadataListItem label="Tier"><Text>{vendor.tier ? tierLabels[vendor.tier] : "No tier"}</Text></MetadataListItem>
          <MetadataListItem label="Next review"><ReviewDue vendor={vendor} /></MetadataListItem>
          <MetadataListItem label="Certificate"><CertificateText vendor={vendor} /></MetadataListItem>
        </MetadataList>
      </Card>
      <TabList value={route.tab} onChange={(value) => onTab(value as VendorTab)} hasDivider aria-label="Vendor sections">
        <Tab value="reviews" label="Reviews" endContent={<Text type="supporting">{detail.reviews.length}</Text>} />
        <Tab value="details" label="Details" />
        <Tab value="history" label="History" />
      </TabList>
      {route.tab === "reviews" && (
        <Reviews detail={detail} access={access} item={route.item} onRecord={() => onTask(vendor.tier ? "review" : "tier")}
          onSaved={onSaved} onAccessChange={onAccessChange} />
      )}
      {route.tab === "details" && <Details vendor={vendor} tiering={detail.tiering} />}
      {route.tab === "history" && (
        <History key={`${vendor.id}:${vendor.revision}`} vendorId={vendor.id} revisions={detail.revisions}
          nextBefore={detail.revisionsNextBefore} tiering={detail.tiering} onAccessChange={onAccessChange} />
      )}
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
    return (
      <EmptyState headingLevel={2} title="No reviews yet"
        description={detail.vendor.tier ? "A review records what was examined, the findings and the decision." : "Answer the tier questions first; the tier sets what a review must examine."}
        actions={operator && detail.vendor.status !== "ended"
          ? <Button label={detail.vendor.tier ? "Record review" : "Answer questions"} variant="secondary" onClick={onRecord} /> : undefined} />
    );
  }
  return (
    <List aria-label="Reviews" hasDividers>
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
  const examined = [
    review.report && { label: "Report", document: review.report },
    review.questionnaire && { label: "Questionnaire", document: review.questionnaire },
  ].filter((entry): entry is { label: string; document: NonNullable<VendorReview["report"]> } => Boolean(entry));
  return (
    <ListItem
      label={(
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Heading level={3}>Review of <DateText value={review.reviewedOn} /></Heading>
          <Text type="supporting" color="secondary">{decisionLabels[review.decision]}</Text>
        </HStack>
      )}
      description={(
        <VStack gap={2}>
          <Person person={review.reviewer} secondary="Reviewer" />
          {examined.map(({ label, document }) => (
            <Text key={label} dir="auto">
              {label}: {document.title}, version {document.version}
              {document.uploadedThrough && <> · Uploaded<ThroughApiToken name={document.uploadedThrough} /></>}
            </Text>
          ))}
          {review.certificate && (
            <Text dir="auto">
              Certificate: {review.certificate.name}, expires <DateText value={review.certificate.expiresOn} />
              {review.certificate.document?.uploadedThrough && (
                <> · Uploaded<ThroughApiToken name={review.certificate.document.uploadedThrough} /></>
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
              <Heading level={4}>Findings</Heading>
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
    <VStack as="section" gap={1} aria-labelledby={id}>
      <Heading level={3} accessibilityLevel={2} id={id}>Links</Heading>
      {items.length === 0
        ? <Text color="secondary">None recorded</Text>
        : narrow ? <VStack gap={0} align="start">{items}</VStack> : <HStack gap={4} wrap="wrap">{items}</HStack>}
    </VStack>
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
              <Person person={vendor.approvedBy} secondary="Approver" />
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
