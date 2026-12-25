import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { LastLoaded, RetryButton } from "../privacy/PrivacyFeedback";
import type { WorkspaceAccess } from "../api";
import { useEvidenceExport } from "../evidence-archive/useEvidenceExport";
import { packListName } from "../framework-packs/frameworkFamilies";
import type { PackSummary } from "../framework-packs/transport";
import { readinessFigureFacts } from "../framework-packs/Readiness";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { Facts, Notice, Page, PageFailure, StatTile, TileGrid } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { meets } from "../workspace-session/capabilities";
import GdprRoleDrawer from "./GdprRoleDrawer";
import { gdprKeys, gdprReadinessQuery } from "./queries";
import {
  updateGdprProfile, type GdprFramework, type GdprProfile, type GdprProfileInput, type GdprReadinessResponse,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";

function TileLabel({ children }: { children: string }) {
  return <Text type="supporting" color="secondary">{children}</Text>;
}

function Fact({ children }: { children: string }) {
  return <Text type="supporting" color="secondary" hasTabularNumbers>{children}</Text>;
}

/** Distinguish an empty register from one with no outstanding items. */
function NothingRecorded() {
  const { t } = useTranslation("privacy");
  return <Text color="secondary">{t("gdpr.empty")}</Text>;
}

function Count({ children }: { children: string }) {
  return <Text hasTabularNumbers>{children}</Text>;
}

function quantity(count: number) {
  return { count, total: formatInlineCount(count) };
}

function OverviewTiles({ data, requirementsHref }: { data: GdprReadinessResponse; requirementsHref: string }) {
  const { t } = useTranslation("privacy");
  const { readiness, processing, requests, breaches, processors } = data;
  const figure = readiness?.figure;

  const requirementsTile: ReactNode = figure && figure.percent !== null ? (
    <StatTile
      label={<TileLabel>{t("gdpr.requirements")}</TileLabel>}
      progress={{ label: t("gdpr.requirementsMet"), value: figure.met, max: Math.max(figure.applicable, 1), isLabelHidden: true }}
      facts={readinessFigureFacts(figure)}
      href={requirementsHref}
      linkLabel={t("gdpr.requirementsLink", {
        met: formatInlineCount(figure.met), total: formatInlineCount(figure.applicable),
      })}
    />
  ) : (
    <StatTile
      label={<TileLabel>{t("gdpr.requirements")}</TileLabel>}
      value={<Text color="secondary">{t("gdpr.noRequirement")}</Text>}
      href={requirementsHref}
      linkLabel={t("gdpr.requirements")}
    />
  );

  const activitiesHref = workspaceHref("processing-activities");
  const reviewLate = processing.overdueReview + processing.neverReviewed;
  const review = data.recordsOfProcessingKept ? t("gdpr.allReviewed") : t("gdpr.reviewLate", quantity(reviewLate));
  const recordsTile = processing.totalActive === 0 ? (
    <StatTile
      label={<TileLabel>{t("gdpr.records")}</TileLabel>}
      value={<NothingRecorded />}
      facts={[<Fact key="kept">{t("gdpr.article30")}</Fact>]}
      href={activitiesHref}
      linkLabel={t("gdpr.noRecords")}
    />
  ) : (
    <StatTile
      label={<TileLabel>{t("gdpr.records")}</TileLabel>}
      value={<Count>{t("gdpr.activities", quantity(processing.totalActive))}</Count>}
      facts={data.controllerObligationsApply ? [
        <Fact key="review">{review}</Fact>,
        <Fact key="basis">{t("gdpr.withoutBasis", quantity(processing.withoutLegalBasis))}</Fact>,
      ] : [
        <Fact key="review">{review}</Fact>,
      ]}
      href={activitiesHref}
      linkLabel={t("gdpr.recordsLink", quantity(processing.totalActive))}
    />
  );

  const retentionTile = processing.totalActive === 0 && data.requestRetentionDays === null ? (
    <StatTile
      label={<TileLabel>{t("gdpr.retention")}</TileLabel>}
      value={<NothingRecorded />}
      href={activitiesHref}
      linkLabel={t("gdpr.noRetention")}
    />
  ) : (
    <StatTile
      label={<TileLabel>{t("gdpr.retention")}</TileLabel>}
      value={<Count>{t("gdpr.withoutPeriod", quantity(processing.withoutRetention))}</Count>}
      facts={[
        <Fact key="requests">
          {data.requestRetentionDays === null
            ? t("gdpr.noRequestPeriod")
            : t("gdpr.requestPeriod", quantity(data.requestRetentionDays))}
        </Fact>,
      ]}
      href={activitiesHref}
      linkLabel={t("gdpr.retentionLink", quantity(processing.withoutRetention))}
    />
  );

  const requestsHref = workspaceHref("data-subject-requests", requests.overdue > 0 ? { queueState: "overdue" } : undefined);
  const requestsTile = requests.total === 0 ? (
    <StatTile
      label={<TileLabel>{t("navigation.data-subject-requests")}</TileLabel>}
      value={<NothingRecorded />}
      href={requestsHref}
      linkLabel={t("gdpr.noRequests")}
    />
  ) : (
    <StatTile
      label={<TileLabel>{t("navigation.data-subject-requests")}</TileLabel>}
      value={<Count>{t("gdpr.open", quantity(requests.open))}</Count>}
      facts={[
        <Fact key="overdue">{t("gdpr.overdue", quantity(requests.overdue))}</Fact>,
        <Fact key="soon">{t("gdpr.dueSoon", quantity(requests.dueSoon))}</Fact>,
      ]}
      href={requestsHref}
      linkLabel={t("gdpr.requestsLink", {
        open: formatInlineCount(requests.open), late: formatInlineCount(requests.overdue),
      })}
    />
  );

  const breachesHref = workspaceHref("incidents", { kind: "personal_data_breach" });
  const breachesTile = breaches.totalIncidents === 0 ? (
    <StatTile
      label={<TileLabel>{t("gdpr.breaches")}</TileLabel>}
      value={<NothingRecorded />}
      href={breachesHref}
      linkLabel={t("gdpr.noBreaches")}
    />
  ) : (
    <StatTile
      label={<TileLabel>{t("gdpr.breaches")}</TileLabel>}
      value={<Count>{t("gdpr.open", quantity(breaches.openBreaches))}</Count>}
      facts={[
        <Fact key="late">{t("gdpr.past72Hours", quantity(breaches.pastDeadline))}</Fact>,
        <Fact key="decision">{t("gdpr.noDecision", quantity(breaches.decisionPending))}</Fact>,
      ]}
      href={breachesHref}
      linkLabel={t("gdpr.breachesLink", {
        open: formatInlineCount(breaches.openBreaches), late: formatInlineCount(breaches.pastDeadline),
      })}
    />
  );

  const vendorsHref = workspaceHref("vendors");
  const processorsTile = processors.personalDataVendors === 0 && processors.activitiesWithTransfers === 0 ? (
    <StatTile
      label={<TileLabel>{t("gdpr.processors")}</TileLabel>}
      value={<NothingRecorded />}
      href={vendorsHref}
      linkLabel={t("gdpr.noProcessors")}
    />
  ) : (
    <StatTile
      label={<TileLabel>{t("gdpr.processors")}</TileLabel>}
      value={<Count>{t("gdpr.vendors", quantity(processors.personalDataVendors))}</Count>}
      facts={[
        <Fact key="agreement">{t("gdpr.withoutAgreement", quantity(processors.withoutAgreement))}</Fact>,
        <Fact key="safeguard">{t("gdpr.withoutSafeguard", quantity(processors.transfersWithoutSafeguard))}</Fact>,
      ]}
      href={vendorsHref}
      linkLabel={t("gdpr.processorsLink", quantity(processors.withoutAgreement))}
    />
  );

  return (
    <TileGrid maxColumns={3} aria-label={t("gdpr.summary")}>
      {requirementsTile}
      {recordsTile}
      {retentionTile}
      {data.controllerObligationsApply && requestsTile}
      {breachesTile}
      {processorsTile}
    </TileGrid>
  );
}

function ReviewsFact({ reviews }: { reviews: GdprReadinessResponse["reviews"] }): ReactNode {
  const { t } = useTranslation("privacy");
  if (reviews.open === 1 && reviews.latestOpen) {
    return (
      <TextLink href={workspaceHref("engagements", { engagement: reviews.latestOpen.id })}>
        {reviews.latestOpen.title}
      </TextLink>
    );
  }
  if (reviews.open > 0 || reviews.closed > 0) {
    const label = reviews.open > 0 ? t("gdpr.open", quantity(reviews.open)) : t("gdpr.closed", quantity(reviews.closed));
    return <TextLink href={workspaceHref("engagements")}>{label}</TextLink>;
  }
  return <Text color="secondary">{t("gdpr.noneYet")}</Text>;
}

function RoleFacts({ profile, reviews }: { profile: GdprProfile | null; reviews: GdprReadinessResponse["reviews"] }) {
  const { t } = useTranslation("privacy");
  const notRecorded = <Text color="secondary">{t("gdpr.notRecorded")}</Text>;
  const text = (value: string | null | undefined) => (value ? <Text>{value}</Text> : notRecorded);
  return (
    <Facts
      placement="page"
      aria-label={t("gdpr.role")}
      items={[
        { label: t("gdpr.roleLabel"), value: profile ? <Text>{t(`gdpr.roles.${profile.role}`)}</Text> : notRecorded },
        { label: t("gdpr.officer"), value: text(profile?.dpoContact) },
        { label: t("gdpr.representative"), value: text(profile?.representativeContact) },
        { label: t("gdpr.authority"), value: text(profile?.leadSupervisoryAuthority) },
        { label: t("gdpr.review"), value: <ReviewsFact reviews={reviews} /> },
      ]}
    />
  );
}

/**
 * The Overview tab of an active GDPR framework page: the pack's readiness beside the records the regulation asks for,
 * each tile opening its register. It counts and never scores.
 */
export default function GdprOverview({
  access,
  framework,
  pack,
  requirementsHref,
}: {
  access: WorkspaceAccess;
  framework: GdprFramework;
  /** The framework as its page names it, for the evidence export. */
  pack: PackSummary;
  requirementsHref: string;
}) {
  const { t } = useTranslation("privacy");
  const query = useQuery(gdprReadinessQuery(access, framework));
  const data = query.data;
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [editing, setEditing] = useState(false);
  const evidenceExport = useEvidenceExport(access, { kind: "framework", pack, name: packListName(pack) });
  const canEdit = access.workspaceId !== "demo" && meets(access, "program_management:workspace");
  const save = useMutation({
    mutationFn: (input: GdprProfileInput) => updateGdprProfile(access, input),
    onSuccess: (profile) => {
      queryClient.setQueryData<GdprReadinessResponse>(gdprKeys.readiness(access, framework), (current) => current && {
        ...current,
        profile,
        controllerObligationsApply: profile.role !== "processor",
      });
      // The other GDPR pack's overview shows the same role.
      void queryClient.invalidateQueries({ queryKey: gdprKeys.all(access) });
      setEditing(false);
      toast.done(t("gdpr.saved"));
    },
  });
  const saveError = save.isError && !(save.error instanceof ApiError && (save.error.status === 401 || save.error.status === 403))
    ? t("gdpr.saveError")
    : undefined;
  return (
    <Page
      type="register"
      secondaryActions={(
        <>
          {evidenceExport.button}
          {canEdit && data && (
            <Button
              label={data.profile ? t("gdpr.edit") : t("gdpr.record")}
              variant="secondary"
              onClick={() => {
                save.reset();
                setEditing(true);
              }}
            />
          )}
        </>
      )}
      facts={data ? <RoleFacts profile={data.profile} reviews={data.reviews} /> : undefined}
      overlays={(
        <>
          {evidenceExport.dialog}
          <OverlayPresence value={editing && data ? data : null}>
            {(opened) => (
              <GdprRoleDrawer
                profile={opened.profile}
                busy={save.isPending}
                error={saveError}
                onSave={(input) => save.mutate(input)}
                onClose={() => setEditing(false)}
              />
            )}
          </OverlayPresence>
        </>
      )}
      notice={data && query.isError ? (
        <PageFailure
          kind="refresh"
          title={t("gdpr.refreshError")}
          description={query.dataUpdatedAt > 0 ? <LastLoaded value={new Date(query.dataUpdatedAt).toISOString()} /> : undefined}
          action={<RetryButton isLoading={query.isRefetching} onClick={() => void query.refetch()} />}
        />
      ) : data && !data.controllerObligationsApply ? (
        <Notice
          status="info"
          title={t("gdpr.processorOnly")}
          description={t("gdpr.processorHelp")}
        />
      ) : undefined}
    >
      {data ? (
        <>
          <OverviewTiles data={data} requirementsHref={requirementsHref} />
          {/* A register page drops its header description, and this line is the one the overview must keep. */}
          <Text type="supporting" color="secondary">{t("gdpr.overview")}</Text>
        </>
      ) : query.isError ? (
        <PageFailure
          kind="load"
          title={t("gdpr.loadError")}
          action={<RetryButton onClick={() => void query.refetch()} />}
        />
      ) : (
        <PageSkeleton kind="overview" label={t("gdpr.loading")} />
      )}
    </Page>
  );
}
