import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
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
  GDPR_ROLE_LABELS, updateGdprProfile, type GdprFramework, type GdprProfile, type GdprProfileInput, type GdprReadinessResponse,
} from "./transport";

/** The page's one line: what the overview is, and what it is not. */
export const GDPR_OVERVIEW_DESCRIPTION =
  "Counts from your own records. It organises evidence and does not decide whether you comply with the law.";

function TileLabel({ children }: { children: string }) {
  return <Text type="supporting" color="secondary">{children}</Text>;
}

function Fact({ children }: { children: string }) {
  return <Text type="supporting" color="secondary" hasTabularNumbers>{children}</Text>;
}

/** A register with no record reads as "Nothing recorded", never as a healthy zero. */
function NothingRecorded() {
  return <Text color="secondary">Nothing recorded</Text>;
}

function Count({ children }: { children: string }) {
  return <Text hasTabularNumbers>{children}</Text>;
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

function OverviewTiles({ data, requirementsHref }: { data: GdprReadinessResponse; requirementsHref: string }) {
  const { readiness, processing, requests, breaches, processors } = data;
  const figure = readiness?.figure;

  const requirementsTile: ReactNode = figure && figure.percent !== null ? (
    <StatTile
      label={<TileLabel>Requirements</TileLabel>}
      progress={{ label: "Requirements met", value: figure.met, max: Math.max(figure.applicable, 1), isLabelHidden: true }}
      facts={readinessFigureFacts(figure)}
      href={requirementsHref}
      linkLabel={`Requirements, ${figure.met} of ${figure.applicable} met`}
    />
  ) : (
    <StatTile
      label={<TileLabel>Requirements</TileLabel>}
      value={<Text color="secondary">No requirement applies</Text>}
      href={requirementsHref}
      linkLabel="Requirements"
    />
  );

  const activitiesHref = workspaceHref("processing-activities");
  const reviewLate = processing.overdueReview + processing.neverReviewed;
  const recordsTile = processing.totalActive === 0 ? (
    <StatTile
      label={<TileLabel>Records of processing</TileLabel>}
      value={<NothingRecorded />}
      facts={[<Fact key="kept">Article 30 not addressed</Fact>]}
      href={activitiesHref}
      linkLabel="Records of processing, nothing recorded"
    />
  ) : (
    <StatTile
      label={<TileLabel>Records of processing</TileLabel>}
      value={<Count>{plural(processing.totalActive, "activity", "activities")}</Count>}
      facts={data.controllerObligationsApply ? [
        <Fact key="review">{data.recordsOfProcessingKept ? "All reviewed on time" : `${reviewLate} not reviewed on time`}</Fact>,
        <Fact key="basis">{`${processing.withoutLegalBasis} without legal basis`}</Fact>,
      ] : [
        <Fact key="review">{data.recordsOfProcessingKept ? "All reviewed on time" : `${reviewLate} not reviewed on time`}</Fact>,
      ]}
      href={activitiesHref}
      linkLabel={`Records of processing, ${plural(processing.totalActive, "activity", "activities")}`}
    />
  );

  const retentionTile = processing.totalActive === 0 && data.requestRetentionDays === null ? (
    <StatTile
      label={<TileLabel>Retention</TileLabel>}
      value={<NothingRecorded />}
      href={activitiesHref}
      linkLabel="Retention, nothing recorded"
    />
  ) : (
    <StatTile
      label={<TileLabel>Retention</TileLabel>}
      value={<Count>{`${processing.withoutRetention} without a period`}</Count>}
      facts={[
        <Fact key="requests">
          {data.requestRetentionDays === null
            ? "Closed requests: no period set"
            : `Closed requests kept ${plural(data.requestRetentionDays, "day", "days")}`}
        </Fact>,
      ]}
      href={activitiesHref}
      linkLabel={`Retention, ${processing.withoutRetention} activities without a retention period`}
    />
  );

  const requestsHref = workspaceHref("data-subject-requests", requests.overdue > 0 ? { queueState: "overdue" } : undefined);
  const requestsTile = requests.total === 0 ? (
    <StatTile
      label={<TileLabel>Data subject requests</TileLabel>}
      value={<NothingRecorded />}
      href={requestsHref}
      linkLabel="Data subject requests, nothing recorded"
    />
  ) : (
    <StatTile
      label={<TileLabel>Data subject requests</TileLabel>}
      value={<Count>{`${requests.open} open`}</Count>}
      facts={[
        <Fact key="overdue">{`${requests.overdue} past deadline`}</Fact>,
        <Fact key="soon">{`${requests.dueSoon} due soon`}</Fact>,
      ]}
      href={requestsHref}
      linkLabel={`Data subject requests, ${requests.open} open, ${requests.overdue} past deadline`}
    />
  );

  const breachesHref = workspaceHref("incidents", { kind: "personal_data_breach" });
  const breachesTile = breaches.totalIncidents === 0 ? (
    <StatTile
      label={<TileLabel>Personal data breaches</TileLabel>}
      value={<NothingRecorded />}
      href={breachesHref}
      linkLabel="Personal data breaches, nothing recorded"
    />
  ) : (
    <StatTile
      label={<TileLabel>Personal data breaches</TileLabel>}
      value={<Count>{`${breaches.openBreaches} open`}</Count>}
      facts={[
        <Fact key="late">{`${breaches.pastDeadline} past 72 hours`}</Fact>,
        <Fact key="decision">{`${breaches.decisionPending} without a decision`}</Fact>,
      ]}
      href={breachesHref}
      linkLabel={`Personal data breaches, ${breaches.openBreaches} open, ${breaches.pastDeadline} past 72 hours`}
    />
  );

  const vendorsHref = workspaceHref("vendors");
  const processorsTile = processors.personalDataVendors === 0 && processors.activitiesWithTransfers === 0 ? (
    <StatTile
      label={<TileLabel>Processors and transfers</TileLabel>}
      value={<NothingRecorded />}
      href={vendorsHref}
      linkLabel="Processors and transfers, nothing recorded"
    />
  ) : (
    <StatTile
      label={<TileLabel>Processors and transfers</TileLabel>}
      value={<Count>{plural(processors.personalDataVendors, "vendor with personal data", "vendors with personal data")}</Count>}
      facts={[
        <Fact key="agreement">{`${processors.withoutAgreement} without agreement`}</Fact>,
        <Fact key="safeguard">{`${processors.transfersWithoutSafeguard} transfers without safeguard`}</Fact>,
      ]}
      href={vendorsHref}
      linkLabel={`Processors and transfers, ${processors.withoutAgreement} without agreement`}
    />
  );

  return (
    <TileGrid maxColumns={3} aria-label="GDPR summary">
      {requirementsTile}
      {recordsTile}
      {retentionTile}
      {data.controllerObligationsApply && requestsTile}
      {breachesTile}
      {processorsTile}
    </TileGrid>
  );
}

const NOT_RECORDED = <Text color="secondary">Not recorded</Text>;

function reviewsFact(reviews: GdprReadinessResponse["reviews"]): ReactNode {
  if (reviews.open === 1 && reviews.latestOpen) {
    return (
      <Link href={workspaceHref("engagements", { engagement: reviews.latestOpen.id })} hasUnderline>
        {reviews.latestOpen.title}
      </Link>
    );
  }
  if (reviews.open > 0 || reviews.closed > 0) {
    const label = reviews.open > 0 ? `${reviews.open} open` : `${reviews.closed} closed`;
    return <Link href={workspaceHref("engagements")} hasUnderline>{label}</Link>;
  }
  return <Text color="secondary">None yet</Text>;
}

function RoleFacts({ profile, reviews }: { profile: GdprProfile | null; reviews: GdprReadinessResponse["reviews"] }) {
  const text = (value: string | null | undefined) => (value ? <Text>{value}</Text> : NOT_RECORDED);
  return (
    <Facts
      placement="page"
      aria-label="GDPR role"
      items={[
        { label: "Role", value: profile ? <Text>{GDPR_ROLE_LABELS[profile.role]}</Text> : NOT_RECORDED },
        { label: "Data protection officer", value: text(profile?.dpoContact) },
        { label: "Representative in the Union", value: text(profile?.representativeContact) },
        { label: "Lead supervisory authority", value: text(profile?.leadSupervisoryAuthority) },
        { label: "GDPR review", value: reviewsFact(reviews) },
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
  requirementsHref,
}: {
  access: WorkspaceAccess;
  framework: GdprFramework;
  requirementsHref: string;
}) {
  const query = useQuery(gdprReadinessQuery(access, framework));
  const data = query.data;
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [editing, setEditing] = useState(false);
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
      toast.done("GDPR role saved.");
    },
  });
  const saveError = save.isError && !(save.error instanceof ApiError && (save.error.status === 401 || save.error.status === 403))
    ? "Could not save the GDPR role. Nothing was changed."
    : undefined;
  return (
    <Page
      type="register"
      secondaryActions={canEdit && data ? (
        <Button
          label={data.profile ? "Edit GDPR role" : "Record GDPR role"}
          variant="secondary"
          onClick={() => {
            save.reset();
            setEditing(true);
          }}
        />
      ) : undefined}
      facts={data ? <RoleFacts profile={data.profile} reviews={data.reviews} /> : undefined}
      overlays={(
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
      )}
      notice={data && query.isError ? (
        <PageFailure
          kind="refresh"
          title="The GDPR overview could not be refreshed"
          loadedAt={query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined}
          isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()}
        />
      ) : data && !data.controllerObligationsApply ? (
        <Notice
          status="info"
          title="You act only as a processor, so the obligations only a controller has are hidden."
          description="Data subject requests and the lawful basis of processing are your customers' to answer. Change your GDPR role if you also decide why personal data is processed."
        />
      ) : undefined}
    >
      {data ? (
        <>
          <OverviewTiles data={data} requirementsHref={requirementsHref} />
          {/* A register page drops its header description, and this line is the one the overview must keep. */}
          <Text type="supporting" color="secondary">{GDPR_OVERVIEW_DESCRIPTION}</Text>
        </>
      ) : query.isError ? (
        <PageFailure
          kind="load"
          title="Could not load the GDPR overview"
          onRetry={() => void query.refetch()}
        />
      ) : (
        <PageSkeleton kind="register" label="Loading GDPR overview" />
      )}
    </Page>
  );
}
