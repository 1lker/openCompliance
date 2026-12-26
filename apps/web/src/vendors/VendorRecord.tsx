import { LinkedAssessments } from "../assessments/Assessments";
import { formatInlineCount, signalCount, tierAnswer, tierQuestion, translate } from "./labels";
import { vendorPublicSignalsQuery } from "./publicSignals";
import { CommentCount } from "../comments/CommentCount";
import { StatusMark } from "../ui/status/StatusMark";
import { RecordStatusSelect } from "../ui/status/RecordStatusSelect";
import { TabCount } from "../ui/layout/TabCount";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { useTranslation } from "react-i18next";
import { goToSection } from "../ui/layout/OutcomePanel";
import { RecordNavigation, type PanelSection } from "../ui/layout/RecordNavigation";
import { Text } from "@astryxdesign/core/Text";
import { useQueries, useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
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
  Notice,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  Rows,
  SettingRows,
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
import { catalogQuery, vendorKeys, vendorSectionQuery } from "./queries";
import { canReadReviewQuestions } from "./questionnaireRules";
import { buildVendorSearch, vendorRecordHref, vendorQuestionnaireHref, type VendorRoute, type VendorTab } from "./route";
import {
  listVendors,
  changeVendor,
  dataSharedLabels,
  lacksDetails,
  decisionLabels,
  dispositionLabels,
  processingRoleLabels,
  statusLabels,
  tierLabels,
  type Tiering,
  type Vendor,
  type VendorDetail,
  type VendorReview,
} from "./transport";
import { applicableTierQuestions } from "./tierQuestions";
import type { Loaded } from "./useVendors";
import type { VendorTask } from "./VendorDrawers";
import {
  CertificateText, ReviewDue, VendorRiskText, VendorStatusText, VendorTreatmentText,
} from "./VendorFacts";
import { History } from "./VendorHistory";
import { RecordNotFound } from "../ui/states";
import { TransferAssessments } from "./TransferAssessments";
import { useKeepsDoraRegister } from "./dora/queries";
import { ictSectionNames, sectionNames, type SectionName } from "./sections";
import { VendorOutcome } from "./VendorOutcome";
import { VendorSection, vendorSectionHeadingId } from "./VendorSection";
import { VendorSignals } from "./VendorSignals";
import { TextLink } from "../ui/layout/TextLink";
import { documentName } from "../shared/documentName";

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
  if (lacksDetails(vendor)) return canManage ? "edit" : null;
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
  get edit() { return translate("addDetails"); },
  get approve() { return translate("approve"); },
  get use() { return translate("markInUse"); },
  get review() { return translate("recordReview"); },
} as const satisfies Partial<Record<VendorTask, string>>;

/** What the tier task opens: its questions or, when the data shared already sets the tier, one confirmation. */
export function tierTaskLabel(vendor: Vendor, tiering: Tiering): string {
  return translate(applicableTierQuestions(vendor, tiering).length > 0 ? "answerTierQuestions" : "setTier");
}

/** The label of a task's button: the first review is started, a later one is recorded. */
export function primaryLabel(task: VendorTask, vendor: Vendor, tiering: Tiering): string {
  if (task === "tier") return tierTaskLabel(vendor, tiering);
  return task === "review" && awaitsFirstReview(vendor) ? translate("startReview") : (primaryLabels as Partial<Record<VendorTask, string>>)[task] ?? "";
}

/**
 * The "..." items of a vendor that can be managed: every step the vendor can take that is not the primary action,
 * offboarding last. `startsAtQuestionnaire` is true when the primary action opens the review questionnaire, so a
 * review can still be recorded directly.
 */
export function vendorMenuItems(
  vendor: Vendor,
  tiering: Tiering,
  primary: VendorTask | null,
  { canApprove, startsAtQuestionnaire }: { canApprove: boolean; startsAtQuestionnaire: boolean },
  run: (task: VendorTask) => void,
): MoreMenuProps["items"] {
  const items = vendorDetailItems(vendor, tiering, primary, startsAtQuestionnaire, run);
  const transitions = vendorTransitions(vendor, { canApprove, canManage: true }, run);
  return [
    ...items,
    ...transitions.filter((item) => !item.variant && item.task !== primary),
    ...(items.length ? [{ type: "divider" as const }] : []),
    ...transitions.filter((item) => item.variant),
  ];
}

function vendorDetailItems(
  vendor: Vendor,
  tiering: Tiering,
  primary: VendorTask | null,
  startsAtQuestionnaire: boolean,
  run: (task: VendorTask) => void,
) {
  if (vendor.status === "ended") return [];
  const recordsReview = vendor.tier && (primary !== "review" || startsAtQuestionnaire);
  return [
    ...(primary !== "edit" ? [{ label: translate("editDetails"), onClick: () => run("edit") }] : []),
    ...(primary !== "tier" && !lacksDetails(vendor) ? [{ label: tierTaskLabel(vendor, tiering), onClick: () => run("tier") }] : []),
    { label: translate("assessRisk"), onClick: () => run("risk") },
    ...(recordsReview ? [{ label: translate("recordReview"), onClick: () => run("review") }] : []),
  ];
}

function vendorTransitions(vendor: Vendor, { canApprove, canManage }: VendorCapabilities, run: (task: VendorTask) => void) {
  const transition = (task: VendorTask, label: string, variant?: "destructive") => ({
    task, label, variant, onClick: () => run(task),
  });
  if (vendor.status === "ended") return canManage ? [transition("reopen", translate("reopenVendor"))] : [];
  return [
    ...(canApprove && vendor.status === "proposed" && !lacksDetails(vendor) && (vendor.tier || !canManage)
      ? [transition("approve", primaryLabels.approve)] : []),
    ...(canManage && vendor.tier && vendor.status === "approved" ? [transition("use", primaryLabels.use)] : []),
    ...(canManage ? [transition("offboard", translate("offboard"), "destructive")] : []),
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
  onTab: (tab: VendorTab | "questionnaire") => void;
  onAccessChange: (error?: ApiError) => void;
}

export function VendorNavigation({ route, detail, access, current, onTab, onAccessChange }:
  Pick<VendorRecordProps, "route" | "access" | "onTab" | "onAccessChange"> & {
    detail: VendorDetail;
    current: VendorTab | "questionnaire";
  }) {
  const { t } = useTranslation("recordNavigation");
  const { t: tVendor } = useTranslation("vendors");
  const { vendor } = detail;
  const canManage = reachesSection(access, "manageVendors");
  const signals = useQuery({ ...vendorPublicSignalsQuery(access, vendor.id), enabled: canManage });
  const sections: PanelSection<VendorTab | "questionnaire">[] = [
    { id: "reviews", label: t("reviews"), endContent: <TabCount value={detail.reviews.length} /> },
    ...(route.questionnaire || (canReadReviewQuestions(access) && vendor.tier !== null && vendor.status !== "ended")
      ? [{ id: "questionnaire" as const, label: tVendor("reviewQuestionnaire") }]
      : []),
    { id: "details", label: t("details") },
    ...(canManage ? [{
      id: "signals" as const, label: t("signals"),
      endContent: <TabCount value={signals.data?.domains.length} />,
    }] : []),
    { id: "history", label: t("history") },
    { id: "comments", label: t("comments"),
      endContent: <CommentCount access={access} kind="vendor" recordId={vendor.id} /> },
  ];
  const href = (vendorId: string, tab: VendorTab | "questionnaire") =>
    tab === "questionnaire" ? vendorQuestionnaireHref(route, vendorId) : vendorRecordHref(route, vendorId, tab);
  return (
    <RecordNavigation key={vendor.id} label={t("vendorSections")} current={current}
      sections={sections.map((section) => ({
        ...section, href: href(vendor.id, section.id), onSelect: () => onTab(section.id),
      }))}
      source={{
        access, queryKey: vendorKeys.switcher, id: vendor.id, switchLabel: t("vendor"), onAccessChange,
        // The other vendor opens at the section this one was opened at.
        href: (id) => current === "details" ? vendorRecordHref(route, id, current, route.section) : href(id, current),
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
}

export function VendorRecord({
  route, state, access, overlays, onTask, onRetry, onOwnerSaved, onSaved, onBack, onTab, onAccessChange,
}: VendorRecordProps) {
  const { t: tVendor } = useTranslation("vendors");
  const heading = useRef<HTMLHeadingElement>(null);
  const host = usePageHostContext();
  const canManage = reachesSection(access, "manageVendors");
  const canApprove = reachesSection(access, "approveVendor");
  const detail = state.data;
  const vendorId = detail?.vendor.id;
  useRecordTitle(detail?.vendor.name);
  const reviewId = route.tab === "reviews" ? route.reviewId : null;
  const reviewShown = !!reviewId && !!detail?.reviews.some((review) => review.id === reviewId);
  const itemShown = !!route.item && !!detail?.reviews.some((review) =>
    review.findings.some((finding) => finding.remediation?.id === route.item));
  useEffect(() => {
    if (vendorId && !itemShown && !reviewShown) heading.current?.focus();
  }, [vendorId, itemShown, reviewShown]);
  const runTask = (task: VendorTask) => onTask(task);
  const backHref = hrefForViewSearch(buildVendorSearch({ ...route, vendorId: null, questionnaire: false }));
  const crumbs = (
    <Breadcrumbs label={tVendor("vendorNavigation")}>
      <BreadcrumbItem href={backHref}
        onClick={(event) => { event.preventDefault(); onBack(); }}>{tVendor("vendors")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{detail?.vendor.name ?? tVendor("vendor")}</BreadcrumbItem>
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
      <Page type="record" title={tVendor("vendor")} breadcrumbs={resolvedCrumbs} overlays={overlays}>
        <RecordNotFound title={tVendor("vendorNotFound")} back={{ href: backHref, label: tVendor("backToVendors") }} />
      </Page>
    );
  }
  if (!detail) {
    if (state.status === "loading") {
      return (
        <PageSkeleton kind="record" label={tVendor("loadingVendor")} hasOutcome hasTabs breadcrumbs={crumbs} overlays={overlays} />
      );
    }
    return (
      <Page type="record" title={tVendor("vendor")} breadcrumbs={crumbs} overlays={overlays}>
        <PageFailure kind="load" title={tVendor("vendorLoadFailed")} onRetry={onRetry} />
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
  const menu = canManage ? vendorDetailItems(vendor, detail.tiering, primary, startsAtQuestionnaire, runTask) : [];
  const questionnaireLink = canOpenQuestionnaire && !startsAtQuestionnaire ? (
    <Button
      label={tVendor("reviewQuestionnaire")}
      variant="secondary"
      href={vendorQuestionnaireHref(route, vendor.id)}
    />
  ) : null;
  // The record assesses risk from its Risk region, so its menu does not repeat that action.
  const isAssessRisk = (item: (typeof menu)[number]) => "label" in item && item.label === tVendor("assessRisk");
  const assessesRisk = menu.some(isAssessRisk);
  const recordMenu = menu.filter((item) => !isAssessRisk(item));
  const headerMenu = recordMenu.length > 0 ? <PageHeaderMenu label={tVendor("moreActions", { name: vendor.name })} items={recordMenu} /> : null;
  const secondaryActions = questionnaireLink && headerMenu ? (
    <Actions>
      {questionnaireLink}
      {headerMenu}
    </Actions>
  ) : (questionnaireLink ?? headerMenu ?? undefined);
  // Public signals are read for those who manage vendors; anyone else opening that tab sees the reviews.
  const tab: VendorTab = route.tab === "signals" && !canManage ? "reviews" : route.tab;

  const summaryFacts = (
    <ContentStack as="section" aria-label={tVendor("vendorSummary")}>
      <Facts
        placement="page"
        items={[
          {
            label: tVendor("owner"),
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
            label: tVendor("tier"),
            value: (
              <Text color={vendor.tier ? undefined : "secondary"}>
                {vendor.tier ? tierLabels[vendor.tier] : tVendor("noTier")}
              </Text>
            ),
          },
          { label: tVendor("nextReview"), value: <ReviewDue vendor={vendor} /> },
          { label: tVendor("certificate"), value: <CertificateText vendor={vendor} showDocument={false} /> },
        ]}
      />
    </ContentStack>
  );

  const navigation = (
    <VendorNavigation route={route} detail={detail} access={access} current={tab}
      onTab={onTab} onAccessChange={onAccessChange} />
  );

  const notice = state.status === "failed" ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title={tVendor("vendorRefreshFailed")}
      description={tVendor("showingTheLastLoadedRecord")}
      onRetry={onRetry}
    />
  ) : reviewId && !reviewShown ? (
    <Notice status="info" title={tVendor("reviewNotInRecent")} />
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
            <RecordStatusSelect label={tVendor("vendorStatus")} value={statusLabels[vendor.status]} transitions={transitions} />
          )}
          {primary && (
            startsAtQuestionnaire
              ? <Button label={primaryLabel(primary, vendor, detail.tiering)} variant="primary" href={vendorQuestionnaireHref(route, vendor.id)} />
              : <Button label={primaryLabel(primary, vendor, detail.tiering)} variant="primary" onClick={() => runTask(primary)} />
          )}
        </>
      )}
      secondaryActions={secondaryActions}
      tabs={navigation}
      facts={summaryFacts}
      plainFacts
      leadFacts={[tVendor("owner"), tVendor("nextReview"), tVendor("tier")]}
      notice={notice}
      overlays={overlays}
    >
      {tab === "reviews" && (
        <>
          <VendorOutcome detail={detail} onOpenDetails={() => onTab("details")} />
          <Reviews
            detail={detail}
            access={access}
            primary={primary}
            startsAtQuestionnaire={startsAtQuestionnaire}
            item={route.item}
            reviewId={reviewId}
            onRecord={() => runTask(vendor.tier ? "review" : "tier")}
            onSaved={onSaved}
            onOutdated={onRetry}
            onAccessChange={onAccessChange}
          />
        </>
      )}
      {tab === "details" && (
        <Details key={vendor.id} onAccessChange={onAccessChange} access={access} vendor={vendor} tiering={detail.tiering} linkedSection={route.section}
          onEditVendor={() => runTask("edit")} onAssessRisk={assessesRisk ? () => runTask("risk") : undefined} />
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

function Reviews({ detail, access, primary, startsAtQuestionnaire, item, reviewId, onRecord, onSaved, onOutdated, onAccessChange }: {
  detail: VendorDetail;
  access: WorkspaceAccess;
  primary: VendorTask | null;
  startsAtQuestionnaire: boolean;
  reviewId?: string | null;
  item: string | null;
  onRecord: () => void;
  onSaved: (message: string) => void;
  /** A form closed after a refused save, so this record is older than what is recorded. */
  onOutdated: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const canManage = reachesSection(access, "manageVendors");
  if (detail.reviews.length === 0) {
    const ended = detail.vendor.status === "ended";
    const description = ended
      ? undefined
      : detail.vendor.tier
        ? startsAtQuestionnaire ? tVendor("reviewHint") : undefined
        : canManage
          // The panel above already says what is missing.
          ? lacksDetails(detail.vendor) ? undefined
            : tVendor(applicableTierQuestions(detail.vendor, detail.tiering).length > 0 ? "tierFirst" : "tierScopeHint")
          : tVendor("noTierAnswers");
    const action = !canManage || ended
      ? undefined
      : !detail.vendor.tier
        ? (primary === "tier" || lacksDetails(detail.vendor) ? undefined : <Button label={tierTaskLabel(detail.vendor, detail.tiering)} variant="secondary" onClick={onRecord} />)
        : primary === "review" && !startsAtQuestionnaire
          ? undefined
          : <Button label={tVendor("recordReview")} variant="secondary" onClick={onRecord} />;
    return (
      <EmptyState headingLevel={2} title={ended ? tVendor("noReviewsRecorded") : tVendor("noReviewsYet")}
        description={description}
        actions={action} />
    );
  }
  return (
    <Rows aria-label={tVendor("reviews")}>
      {detail.reviews.map((review) => (
        <ReviewItem key={review.id} review={review} linked={review.id === reviewId} access={access} item={item} onSaved={onSaved} onOutdated={onOutdated}
          onAccessChange={onAccessChange} />
      ))}
    </Rows>
  );
}

function ReviewItem({ review, linked, access, item, onSaved, onOutdated, onAccessChange }: {
  review: VendorReview;
  linked: boolean;
  access: WorkspaceAccess;
  item: string | null;
  onSaved: (message: string) => void;
  /** A form closed after a refused save, so this record is older than what is recorded. */
  onOutdated: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (linked) {
      heading.current?.focus();
      heading.current?.scrollIntoView({ block: "center" });
    }
  }, [linked]);
  const opensDocuments = access.role === "operator"
    && access.workspaceId !== "demo"
    && reachesSection(access, "evidenceDocuments");
  const examinedDocument = (document: NonNullable<VendorReview["report"]>) => (
    <Text dir="auto">
      {opensDocuments ? (
        <TextLink href={hrefForViewSearch(documentSearch(document.documentId))} type="inherit">
          {tVendor("version", { title: documentName(document.title), number: formatInlineCount(document.version) })}
        </TextLink>
      ) : (
        tVendor("version", { title: documentName(document.title), number: formatInlineCount(document.version) })
      )}
      {document.uploadedThrough && <> {tVendor("uploaded")}<ThroughApiToken name={document.uploadedThrough} /></>}
    </Text>
  );
  const inAppAnswers = review.questionnaireAnswerCount ?? 0;
  const certificate = review.certificate;
  const examined: FactItem[] = [
    ...(review.report ? [{ label: tVendor("report"), value: examinedDocument(review.report) }] : []),
    ...(review.questionnaire || inAppAnswers > 0
      ? [{
        label: tVendor("questionnaire"),
        value: (
          <TightStack>
            {review.questionnaire && examinedDocument(review.questionnaire)}
            {inAppAnswers > 0 && (
              <Text>{tVendor("appAnswers", { count: inAppAnswers, number: formatInlineCount(inAppAnswers) })}</Text>
            )}
          </TightStack>
        ),
      }]
      : []),
    ...(certificate
      ? [{
        label: tVendor("certificate"),
        value: (
          <TightStack>
            <Text dir="auto">{certificate.name}{tVendor("expiresDate")} <DateText value={certificate.expiresOn} /></Text>
            {certificate.document
              ? examinedDocument(certificate.document)
              : <Text type="supporting" color="secondary">{tVendor("noDocument")}</Text>}
          </TightStack>
        ),
      }]
      : []),
    ...(review.publicSignals
      ? [{
        label: tVendor("publicSignals"),
        value: (
          <Text hasTabularNumbers>
            {signalCount(review.publicSignals)}
            {review.publicSignals.readAt && <>{tVendor("readDate")} <DateText value={review.publicSignals.readAt} withTime /></>}
          </Text>
        ),
      }]
      : []),
  ];
  return (
    <ListItem
      label={(
        <ItemLines
          lead={(
            <Heading level={3} accessibilityLevel={2} ref={heading} tabIndex={-1}>
              {tVendor("reviewOf")} <DateText value={review.reviewedOn} />
            </Heading>
          )}
          supporting={<InlineFacts items={[personInSentence(review.reviewer),
            review.decision === "continue"
              ? <StatusMark key="decision" form="done" label={decisionLabels[review.decision]} />
              : decisionLabels[review.decision]]} />}
        />
      )}
      description={(
        <ContentStack>
          {review.decisionNotes && <Text>{review.decisionNotes}</Text>}
          {review.findings.length > 0 && (
            <ContentStack>
              <Text type="label" color="secondary">{tVendor("findings")}</Text>
              {review.findings.map((finding) => (
                <FindingRemediation key={finding.id} finding={finding} access={access} linked={item}
                  onSaved={onSaved} onOutdated={onOutdated} onAccessChange={onAccessChange} />
              ))}
            </ContentStack>
          )}
          {examined.length > 0
            ? <Facts placement="stack" items={examined} />
            : review.documentsNotShared === 0 && <Text color="secondary">{tVendor("nothingExaminedWasRecorded")}</Text>}
          {review.documentsNotShared > 0 && (
            <Text color="secondary">
              {tVendor("unshared", { count: review.documentsNotShared, number: formatInlineCount(review.documentsNotShared) })}
            </Text>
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
  const { t: tVendor } = useTranslation("vendors");
  const id = useId();
  const narrow = useIsNarrow();
  const links = [
    [tVendor("website"), vendor.website],
    [tVendor("trustPage"), vendor.trustPageUrl],
    [tVendor("securityPage"), vendor.securityPageUrl],
    [tVendor("dataProcessingAgreement"), vendor.dpaUrl],
    [tVendor("subprocessorList"), vendor.subprocessorsUrl],
  ].filter((link): link is [string, string] => typeof link[1] === "string" && isHttpsLink(link[1]));
  const items = links.map(([label, href]) => <TextLink key={label} href={href} isExternalLink>{label}</TextLink>);
  return (
    <Region title={tVendor("links")} headingId={id}>
      {items.length === 0
        ? <Text color="secondary">{tVendor("noneRecorded")}</Text>
        : narrow ? <TightStack>{items}</TightStack> : <InlineRow>{items}</InlineRow>}
    </Region>
  );
}

function CatalogReference({ access, catalogVendorId }: { access: WorkspaceAccess; catalogVendorId: string }) {
  const { t: tVendor } = useTranslation("vendors");
  const id = useId();
  const canRead = meets(access, READ_VENDOR_CATALOG_REQUIRES);
  const catalog = useQuery({ ...catalogQuery(access), enabled: canRead });
  const entry = catalog.data?.vendors.find((vendor) => vendor.id === catalogVendorId);
  if (!canRead || !entry) return null;
  return (
    <Region title={tVendor("catalogReference")} headingId={id}>
      <CatalogFacts access={access} vendor={entry} context="record" showDivider={false} />
    </Region>
  );
}

function Details({ onAccessChange, access, vendor, tiering, linkedSection, onEditVendor, onAssessRisk }: {
  onAccessChange: (error?: ApiError) => void;
  access: WorkspaceAccess; vendor: Vendor; tiering: Tiering; onEditVendor: () => void; onAssessRisk?: () => void;
  /** The section the address names, brought into view once its records are read. */
  linkedSection?: SectionName | null;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const applicable = applicableTierQuestions(vendor, tiering);
  const answers = tiering.questions
    .filter((question) => vendor.tierAnswers?.[question.id] || applicable.includes(question))
    .map((question) => {
      const answer = question.options.find((option) => option.id === vendor.tierAnswers?.[question.id]);
      return { label: tierQuestion(question), value: answer ? tierAnswer(answer.id, answer.label) : tVendor("notAnswered") };
    });
  // A reason recorded while there was no agreement stays on the record after one is given.
  const agreementOnRecord = vendor.dpaReference && vendor.dpaSignedOn
    ? <>{vendor.dpaReference}{tVendor("signedDate")} <DateText value={vendor.dpaSignedOn} /></>
    : vendor.dpaUrl && isHttpsLink(vendor.dpaUrl)
      ? <TextLink href={vendor.dpaUrl} isExternalLink>{tVendor("openAgreement")}</TextLink> : null;
  const agreement = agreementOnRecord
    ? vendor.dpaExemptionReason ? <>{agreementOnRecord}{tVendor("previousReason")} {vendor.dpaExemptionReason}</> : agreementOnRecord
    : vendor.dpaExemptionReason ? tVendor("noneReason", { reason: vendor.dpaExemptionReason }) : tVendor("noAgreementRecorded");
  const serviceItems: FactItem[] = [
    { label: tVendor("dataShared"), value: vendor.dataShared ? dataSharedLabels[vendor.dataShared] : tVendor("notRecorded") },
    { label: tVendor("processingRole"), value: vendor.processingRole ? processingRoleLabels[vendor.processingRole] : tVendor("notRecorded") },
    { label: tVendor("country"), value: vendor.country ?? tVendor("notRecorded") },
    { label: tVendor("legalEntity"), value: vendor.legalEntity ?? tVendor("notRecorded") },
  ];
  const agreementItems: FactItem[] = [
    {
      label: tVendor("approval"),
      value: vendor.approvedOn && vendor.approvedBy ? (
        <TightStack>
          <Person person={vendor.approvedBy} secondary={tVendor("approver")} inline />
          <Text>{tVendor("approved")} <DateText value={vendor.approvedOn} />{vendor.approvalConditions ? tVendor("approvalNote", { conditions: vendor.approvalConditions }) : ""}</Text>
        </TightStack>
      ) : tVendor("notApprovedYet"),
    },
    {
      label: tVendor("contract"),
      value: vendor.contractReference && vendor.contractSignedOn
        ? <>{vendor.contractReference}{tVendor("signedDate")} <DateText value={vendor.contractSignedOn} /></>
        : tVendor("noContractRecorded"),
    },
    { label: tVendor("dataProcessingAgreement"), value: agreement },
    ...(vendor.endedOn && vendor.dataDisposition
      ? [{
        label: tVendor("offboarding"),
        value: (
          <TightStack>
            <Text>{tVendor("ended")} <DateText value={vendor.endedOn} /></Text>
            <Text>{tVendor("disposition", { status: dispositionLabels[vendor.dataDisposition], confirmation: vendor.dispositionConfirmation })}</Text>
          </TightStack>
        ),
      }]
      : []),
  ];
  const keepsSections = reachesSection(access, "manageVendors");
  const keepsDoraRegister = useKeepsDoraRegister(access);
  const shownSections: readonly SectionName[] = keepsDoraRegister ? [...sectionNames, ...ictSectionNames] : sectionNames;
  const sectionReads = useQueries({
    queries: shownSections.map((section) => ({ ...vendorSectionQuery(access, vendor.id, section), enabled: keepsSections })),
  });
  // The section whose form or question is open, and whether it was a row then. It stays where it is until that closes,
  // so a colleague's change that arrives meanwhile cannot take the form down with what was typed.
  const [held, setHeld] = useState<{ section: SectionName; isRow: boolean; isOpen: boolean }>();
  // A section with nothing in it is one row of a single list; the one the address names keeps its place and heading.
  const isWithoutRecords = (section: SectionName) => {
    const read = sectionReads[shownSections.indexOf(section)];
    return section !== linkedSection && !read?.isError && read?.data?.items.length === 0;
  };
  // A subcontractor works under a contract, so its section comes with the vendor's first one.
  const isOffered = (section: SectionName) => section !== "ictSubcontractors" || section === linkedSection || held?.section === section
    || !isWithoutRecords("ictContracts") || !isWithoutRecords(section);
  const isEmptySection = (section: SectionName) =>
    held?.isOpen && held.section === section ? held.isRow : isWithoutRecords(section);
  const vendorRecords = (section: SectionName, isRow: boolean) => (
    <VendorSection key={`${vendor.id}:${section}`} section={section} vendor={vendor} access={access} isRow={isRow}
      isLinked={section === linkedSection} onEditVendor={onEditVendor} onAccessChange={onAccessChange}
      onOpenChange={(isOpen) => setHeld(isOpen ? { section, isRow, isOpen } : (last) => last && { ...last, isOpen })} />
  );
  const emptySections = keepsSections ? shownSections.filter((section) => isOffered(section) && isEmptySection(section)) : [];
  const emptyHeadingId = useId();
  // Once closed, a section with its first record moves up the page, and one without its last moves back. The button that
  // had the focus goes with the old place, so the focus follows to the new one.
  const closed = held && !held.isOpen ? held : undefined;
  const movedTo = !closed || isWithoutRecords(closed.section) === closed.isRow ? undefined
    : closed.isRow ? vendorSectionHeadingId(vendor.id, closed.section) : emptyHeadingId;
  useEffect(() => {
    if (!closed) return;
    const frame = requestAnimationFrame(() => {
      if (movedTo) goToSection(movedTo);
      setHeld(undefined);
    });
    return () => cancelAnimationFrame(frame);
  }, [closed, movedTo]);
  // Grouped the way a reviewer reads a vendor: what it does with our data and how risky that is, what is agreed with it,
  // its agreements, services, subprocessors and stakeholders, how its tier was answered, then where its own pages are (DESIGN.md "Record page": headed regions, long text at a reading measure).
  return (
    <>
      <DetailRegion title={tVendor("service")}>
        <WrittenText as="p" dir="auto">{vendor.service}</WrittenText>
        <Facts placement="pane" aria-label={tVendor("service")} items={serviceItems} />
      </DetailRegion>
      <Region title={tVendor("risk")} actions={onAssessRisk ? (
        <Button label={tVendor("assessRisk")} variant="secondary" onClick={onAssessRisk} />
      ) : undefined}>
        {vendor.risk?.inherentScores ? (
          <Facts placement="pane" aria-label={tVendor("risk")} items={[
            { label: tVendor("inherentRisk"), value: <VendorRiskText vendor={vendor} assessment="inherent" /> },
            { label: tVendor("residualRisk"), value: <VendorRiskText vendor={vendor} assessment="residual" /> },
            { label: tVendor("treatment"), value: <VendorTreatmentText vendor={vendor} /> },
          ]} />
        ) : <Text color="secondary">{tVendor("notAssessed")}</Text>}
      </Region>
      <LinkedAssessments kind="transfer" access={access} vendor={vendor.id} />
      {reachesSection(access, "manageVendors") && (
        <TransferAssessments key={vendor.id} vendor={vendor} access={access} onAccessChange={onAccessChange} />
      )}
      <Region title={tVendor("approvalAndContracts")}>
        <Facts placement="pane" aria-label={tVendor("approvalAndContracts")} items={agreementItems} />
      </Region>
      {keepsSections && shownSections.filter((section) => !isEmptySection(section)).map((section) => vendorRecords(section, false))}
      {answers.length > 0 && (
        <Region title={tVendor("tierAnswers")}>
          <Facts placement="stack" aria-label={tVendor("tierAnswers")} items={answers} />
        </Region>
      )}
      <VendorLinks vendor={vendor} />
      {vendor.catalogVendorId && <CatalogReference access={access} catalogVendorId={vendor.catalogVendorId} />}
      {emptySections.length > 0 && (
        <Region title={tVendor("notRecordedYet")} headingId={emptyHeadingId} isFocusTarget>
          <SettingRows aria-label={tVendor("notRecordedYet")}>{emptySections.map((section) => vendorRecords(section, true))}</SettingRows>
        </Region>
      )}
    </>
  );
}
