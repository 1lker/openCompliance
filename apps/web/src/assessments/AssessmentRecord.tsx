import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import { RetryButton } from "../privacy/PrivacyFeedback";
import { riskRecordHref } from "../risk-register/route";
import { processingActivityRecordHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { Facts, ListRow, PageFailure, Region, Rows, TextLink, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { vendorHref } from "../vendors/route";
import { mechanisms } from "./AssessmentForm";
import { ASSESSMENT_RESULT_ID } from "./AssessmentOutcome";
import { isEnteredForApprover } from "./openingSentence";
import { type Kind, type Version, type Fields, canManage, useOptions, useSelection } from "./queries";

export function ReviewDate({ fields, isLabelled = false }: {
  fields: Fields;
  /** It stands in a column named for it, so the date comes without its label. */
  isLabelled?: boolean;
}) {
  const { t } = useTranslation("privacy");
  if (isLabelled && fields.reviewDate) return <DateText value={fields.reviewDate} />;
  return fields.reviewDate ? (
    <DueText date={fields.reviewDate} state="none" prefix={t("assessment.reviewDate")} />
  ) : (
    <Text color="secondary">{t("assessment.unscheduled")}</Text>
  );
}

export function AssessmentFacts({ row, peek = false }: { row: Version; peek?: boolean }) {
  const { t } = useTranslation("privacy");
  const f = row.fields;
  return (
    <Facts placement={peek ? "peek" : "page"}>
      {!peek && (
        <MetadataListItem label={t("assessment.status")}>
          <LifecycleText kind="assessment" state={f.status} />
        </MetadataListItem>
      )}
      <MetadataListItem label={t("assessment.owner")}>
        <Person person={row.owner} inline />
      </MetadataListItem>
      {row.approver && (
        <MetadataListItem
          label={t(row.legacy || row.awaitingApproval || f.status === "approved" ? "assessment.approver" : "assessment.proposedApprover")}
        >
          <Person
            person={row.approver}
            inline
            secondary={f.singleOperator ? t("processing.noIndependentApprover") : undefined}
          />
        </MetadataListItem>
      )}
      {row.submittedBy ? (
        <MetadataListItem label={t("approval.submittedBy")}>
          <Person person={row.submittedBy} inline secondary={row.submittedAt ? <DateText value={row.submittedAt} withTime /> : undefined} />
        </MetadataListItem>
      ) : (row.awaitingApproval || isEnteredForApprover(row)) && (
        <MetadataListItem label={t(row.awaitingApproval ? "approval.submittedBy" : "processing.recordedBy")}>
          <Person person={row.recordedBy} inline secondary={<DateText value={row.recordedAt} withTime />} />
        </MetadataListItem>
      )}
      {f.approvalDate && (
        <MetadataListItem label={t("assessment.approvalDate")}>
          <DateText value={f.approvalDate} />
        </MetadataListItem>
      )}
      <MetadataListItem label={t("assessment.reviewDate")}>
        {f.reviewDate ? <DateText value={f.reviewDate} /> : t("assessment.unscheduled")}
      </MetadataListItem>
      <MetadataListItem label={t("assessment.recorded")}>
        <DateText value={row.recordedAt} withTime />
      </MetadataListItem>
    </Facts>
  );
}

export function AssessmentRecord({ access, kind, row }: { access: WorkspaceAccess; kind: Kind; row: Version }) {
  const { t, i18n } = useTranslation("privacy");
  const options = useOptions(access, true);
  const data = options.data;
  const share = useSelection(access, kind, row.id);
  const f = row.fields;
  const fact = (key: keyof Fields, value = f[key], label = t(`assessment.${key}`)) =>
    value ? (
      <MetadataListItem key={key} label={label}>
        <WrittenText>{String(value)}</WrittenText>
      </MetadataListItem>
    ) : null;
  const links = (risks: string[] = [], controls: string[] = []) =>
    data && (
      <>
        {risks.map((id) => (
          <TextLink key={"r" + id} href={riskRecordHref(id)}>
            {data.risks.find((r) => r.id === id)?.name ?? t("assessment.risk")}
          </TextLink>
        ))}
        {controls.map((id) => (
          <TextLink key={"c" + id} href={controlRecordHref(id)}>
            {data.controls.find((r) => r.id === id)?.name ?? t("assessment.control")}
          </TextLink>
        ))}
      </>
    );
  return (
    <>
      <Region title={t("assessment.scope")}>
        <WrittenText>{f.description}</WrittenText>
        {canManage(access) &&
          (options.isError ? (
            <PageFailure
              kind="load"
              title={t("assessment.load")}
              action={<RetryButton onClick={() => void options.refetch()} />}
            />
          ) : !data ? (
            <RegionSkeleton label={t("assessment.loading")} rows={2} />
          ) : (
            <TightStack>
              {row.activityIds.map((id) => (
                <TextLink key={id} href={processingActivityRecordHref(id)}>
                  {data.activities.find((a) => a.id === id)?.name ?? t("assessment.activity")}
                </TextLink>
              ))}
              {row.vendorId && (
                <TextLink href={vendorHref(row.vendorId)}>
                  {data.vendors.find((v) => v.id === row.vendorId)?.name ?? t("assessment.vendor")}
                </TextLink>
              )}
              {links(f.riskIds)}
            </TightStack>
          ))}
      </Region>
      {kind === "transfer" ? (
        <>
          <Region title={t("assessment.parties")}>
            <Facts placement="stack">
              {fact("exporter")}
              {fact("importer")}
              {fact(
                "destination",
                f.destination
                  ? new Intl.DisplayNames([i18n.language], { type: "region" }).of(f.destination)
                  : undefined,
              )}
              {fact(
                "mechanism",
                f.mechanism && mechanisms.includes(f.mechanism) ? t(`assessment.${f.mechanism}`) : f.mechanism,
              )}
              {fact("categories")}
              {fact("law")}
            </Facts>
          </Region>
          <Region title={t("assessment.supplementary")}>
            <Facts placement="stack">
              {fact("technical", f.technical || t("processing.missing"))}
              {fact("contractual")}
              {fact("organisational")}
              {fact("measures")}
            </Facts>
          </Region>
        </>
      ) : (
        <>
          <Region title={t("assessment.processing")}>
            <Facts placement="stack">
              {fact("purposes", f.purposes || t("processing.missing"))}
              {fact("necessity")}
              {fact("measures")}
            </Facts>
          </Region>
          {f.harms?.map((h, index) => (
            <Region key={index} title={t("assessment.riskNumber", { number: index + 1 })}>
              <WrittenText>{h.harm}</WrittenText>
              <Facts placement="stack">
                <MetadataListItem label={t("assessment.likelihood")}>
                  {t(`assessment.${h.likelihood}`)}
                </MetadataListItem>
                <MetadataListItem label={t("assessment.severity")}>
                  {t(`assessment.${h.severity}`)}
                </MetadataListItem>
                <MetadataListItem label={t("assessment.response")}>
                  <WrittenText>{h.measures}</WrittenText>
                </MetadataListItem>
              </Facts>
              <TightStack>{links(h.riskIds, h.controlIds)}</TightStack>
            </Region>
          ))}
          <Region title={t("assessment.consultation")}>
            <Facts placement="stack">
              {fact("dpoAdvice")}
              {fact("subjectViews")}
              {fact(
                "priorConsultation",
                f.priorConsultation == null
                  ? t("processing.missing")
                  : t(f.priorConsultation ? "assessment.yes" : "assessment.no"),
              )}
            </Facts>
          </Region>
        </>
      )}
      <Region title={t("assessment.result")} headingId={ASSESSMENT_RESULT_ID} isFocusTarget>
        <Facts placement="stack">
          {fact(
            "outcome",
            f.outcome ? t(`assessment.${f.outcome}`) : t("processing.missing"),
            // Until the version is approved, the sentence above calls it proposed, and so does its label. A record from
            // before the full form holds a decision that was made.
            f.outcome && !row.legacy && (row.awaitingApproval || f.status !== "approved") ? t("assessment.opening.proposedDecision") : undefined,
          )}
          {fact("conclusion")}
          {fact("residualRisk")}
        </Facts>
      </Region>
      {data && canManage(access) && (
        <Region title={t("assessment.sharing")}>
          <Text color="secondary">{t("assessment.shareHelp")}</Text>
          {share.isError && <PageFailure kind="refresh" title={t("assessment.shareFailed")} />}
          {!data.engagements.length && <Text>{t("assessment.noEngagement")}</Text>}
          {data.engagements.length > 0 && <Rows aria-label={t("assessment.sharing")}>{data.engagements.map((e) => {
            const selected = row.selections.includes(e.id);
            return (
              <ListRow
                key={e.id}
                title={e.name}
                action={(
                  <Button
                    variant="secondary"
                    label={t(selected ? "assessment.unshare" : "assessment.share")}
                    isDisabled={share.isPending}
                    onClick={() => share.mutate({ engagementId: e.id, selected: !selected })}
                  />
                )}
              />
            );
          })}</Rows>}
        </Region>
      )}
    </>
  );
}
