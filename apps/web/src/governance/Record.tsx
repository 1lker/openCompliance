import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { assetHref } from "../assets/route";
import { controlHref } from "../controls/links";
import { policyRecordHref } from "../policies/policyRoute";
import { buildRecordHref } from "../processing-activities/route";
import { riskRecordHref } from "../risk-register/route";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, Page, PageFailure, TextLink, TightStack } from "../ui/layout";
import { RecordText, RecordTexts } from "../ui/layout/RecordTexts";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { vendorHref } from "../vendors/route";
import { levels, linkGroups, records, statuses, type Kind, type LinkGroup, type Named, type Revision } from "./api";
import { FrameworkRequirements } from "./FrameworkRequirements";
import { GovernanceOutcome } from "./GovernanceOutcome";
import { ImpactLevel, ProcessExercises, Target, TargetTiles } from "./ProcessRecord";
import { initialLinks } from "./RelatedFields";

const hrefs: Record<LinkGroup, (id: string) => string> = { assets: id => assetHref(id, null), controls: controlHref, risks: riskRecordHref, policies: policyRecordHref, vendors: vendorHref, activities: buildRecordHref };

export function linkedTitles(links: Named[], type: LinkGroup) {
  return links.map(link => <TextLink key={type + link.id} href={hrefs[type](link.id)}>{link.title}</TextLink>);
}

function Links({ links, type }: { links: Named[]; type: LinkGroup }) {
  const { t } = useTranslation();
  if (!links.length) return <Text color="secondary">{t("governance.none")}</Text>;
  return <TightStack>{linkedTitles(links, type)}</TightStack>;
}

export function Status({ record }: { record: Revision }) {
  const { t } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  const state = statuses[record.kind].find(value => value === record.details?.status);
  return state ? <LifecycleText kind="governance" state={state} /> : <Text color="secondary">{t("notRecorded")}</Text>;
}

export function ReviewDate({ record, compact }: { record: Revision; compact?: boolean }) {
  const { t } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  const state = record.reviewState;
  if (record.details?.status === "retired") return null;
  return <DueText date={record.details?.nextReview ?? null} prefix={compact ? t("review") : undefined} noDateText={t("unscheduled")}
    state={state === "overdue" || state === "due_today" || state === "due_soon" ? state : "none"} />;
}

export function RiskLevel({ record }: { record: Revision }) {
  const { t } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  return <>{record.details && levels.includes(record.riskCategory ?? "") ? t(String(record.riskCategory)) : record.riskCategory}</>;
}

function Properties({ record, full, shared }: { record: Revision; full: boolean; shared: boolean }) {
  const { t } = useTranslation(undefined, { keyPrefix: "governance" });
  const { t: g } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  const d = record.details;
  const process = record.kind === "process";
  // A page's panel dates the last and the next review, unless the record is retired or holds no details. A process's page
  // also shows its targets as tiles.
  const hasDates = !full || d?.status === "retired" || (!process && !d);
  return <Facts placement={full ? "page" : "peek"}>
    {shared && <MetadataListItem label={g("shared")}>{g("revision", { number: record.revision })}</MetadataListItem>}
    <MetadataListItem label={t("owner")}><Person person={record.owner} inline /></MetadataListItem>
    {process && <>
      <MetadataListItem label={g("process.impactLevel")}><ImpactLevel record={record} /></MetadataListItem>
      {!full && <>
        <MetadataListItem label={g("process.tolerable")}><Target minutes={d?.tolerableMinutes} /></MetadataListItem>
        <MetadataListItem label={g("process.recoveryTime")}><Target minutes={d?.recoveryTimeMinutes} /></MetadataListItem>
        <MetadataListItem label={g("process.recoveryPoint")}><Target minutes={d?.recoveryPointMinutes} /></MetadataListItem>
      </>}
    </>}
    {hasDates && <MetadataListItem label={g("lastReviewed")}>{d?.lastReviewed ? <DateText value={d.lastReviewed} /> : g("notRecorded")}</MetadataListItem>}
    {hasDates && d?.status !== "retired" && <MetadataListItem label={g("nextReview")}><ReviewDate record={record} /></MetadataListItem>}
    {record.kind === "obligation" && <>
      {d?.obligationKind && <MetadataListItem label={g("obligationKind")}>{g(d.obligationKind)}</MetadataListItem>}
      <MetadataListItem label={t("source")}>{d?.sourceUrl ? <TextLink href={d.sourceUrl}>{record.source}</TextLink> : record.source}</MetadataListItem>
      {d?.owedTo && <MetadataListItem label={g("owedTo")}>{d.owedTo}</MetadataListItem>}
    </>}
    {record.kind === "ai_system" && <>
      {d?.organisationRole && <MetadataListItem label={g("organisationRole")}>{g(d.organisationRole)}</MetadataListItem>}
      <MetadataListItem label={t("provider")}>{record.provider}</MetadataListItem>
      {d?.model && <MetadataListItem label={g("model")}>{d.model}</MetadataListItem>}
      <MetadataListItem label={g("riskCategory")}><RiskLevel record={record} /></MetadataListItem>
      {d?.personalData != null && <MetadataListItem label={g("personalData")}>{g(d.personalData ? "yes" : "no")}</MetadataListItem>}
    </>}
    <MetadataListItem label={t("updated")}><InlineFacts>
      <DateText value={record.recordedAt} /><Person person={record.actor} inline />
    </InlineFacts></MetadataListItem>
  </Facts>;
}

function Contents({ record, full, shared, access }: { access: WorkspaceAccess; record: Revision; full: boolean; shared: boolean }) {
  const { t } = useTranslation(undefined, { keyPrefix: "governance" });
  const { t: g } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  const d = record.details;
  const links = initialLinks(record);
  const process = record.kind === "process";
  // The links a reader expects are named when there are none; the others show only once one is linked.
  const expected: readonly LinkGroup[] = process ? ["assets"] : ["controls", "risks"];
  const linkTitle = (key: LinkGroup) => key === "assets" ? g("process.systems") : key === "controls" || key === "risks" ? t(key) : g(key);
  const block = (key: string, label: string, children: ReactNode) => full
    ? <RecordText key={key} label={label}>{children}</RecordText>
    : <PeekBlock key={key} title={label}>{children}</PeekBlock>;
  const text = (key: string, value?: string | null) => value && block(key, g(key), <WrittenText>{value}</WrittenText>);
  const words = <>
    {record.kind === "obligation" && <>
      {block("requirement", t("requirement"), <WrittenText>{record.requirement ?? ""}</WrittenText>)}
      {text("exclusionReason", d?.exclusionReason)}
    </>}
    {process && <>
      {block("impact", g("process.impact"), <WrittenText>{d?.impact ?? ""}</WrittenText>)}
      {d?.workaround && block("workaround", g("process.workaround"), <WrittenText>{d.workaround}</WrittenText>)}
      {!shared && !full && block("exercises", g("process.exercises"), <ProcessExercises record={record} />)}
    </>}
    {record.kind === "ai_system" && <>
      {text("purpose", record.purpose)}
      {text("dataUsed", record.dataUsed)}
      {text("affectedPeople", d?.affectedPeople)}
      {block("riskReason", g("riskReason"), <TightStack>
        {d?.riskReason && <WrittenText>{d.riskReason}</WrittenText>}
        <Text color="secondary">{g("riskHelp")}</Text>
      </TightStack>)}
      {text("oversight", d?.oversight)}
    </>}
  </>;
  const linked = <>
    {full && !shared && !process && <FrameworkRequirements access={access} controls={links.controls} />}
    {!shared && linkGroups.map(key => (expected.includes(key) || links[key].length > 0)
      && block(key, linkTitle(key), <Links links={links[key]} type={key} />))}
  </>;
  if (!full) return <>{words}{linked}</>;
  return <>
    {process && <Region title={g("process.targets")}><TargetTiles record={record} /></Region>}
    <RecordTexts>{words}</RecordTexts>
    {/* With none, the panel at the top of the page already says so. */}
    {process && !shared && Boolean(record.exercises?.length) && <Region title={g("process.exercises")}><ProcessExercises record={record} /></Region>}
    {!shared && <Region title={g("linkedRecords")}><RecordTexts>{linked}</RecordTexts></Region>}
  </>;
}

export function Detail({ id, access, kind, onClose, onPrevious, onNext, hasNavigation, onEdit, full, back, href, engagement }: {
  id: string; access: WorkspaceAccess; kind: Kind; onClose: () => void;
  onPrevious?: () => void; onNext?: () => void; hasNavigation?: boolean; onEdit?: (record: Revision) => void;
  full: boolean; back: string; href: string; engagement?: string;
}) {
  const { t } = useTranslation(undefined, { keyPrefix: "governance" });
  const { t: g } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  const query = useQuery(records(access, kind, 1, "", id, { engagement }));
  const record = query.isError ? undefined : query.data?.items[0];
  // Until the record is read its page is named after what it is, never after the form's "System name" field.
  const title = record?.title ?? t(kind === "ai_system" ? "record_ai_system" : "name_" + kind);
  const status = record && <Status record={record} />;
  const edit = record && onEdit && <Button variant="primary" label={t("edit")} onClick={() => onEdit(record)} />;
  const facts = record && <Properties record={record} full={full} shared={!onEdit} />;
  const code = query.error instanceof ApiError ? query.error.status : 0;
  const body = query.isError ? <PageFailure kind="load" title={code === 403 ? g("denied") : t(code === 404 ? "missing" : "load")}
    onRetry={() => void query.refetch()} /> : !record ? <PeekSkeleton label={t("loading")} />
    : <Contents access={access} record={record} full={full} shared={!onEdit} />;
  const leadFacts = [t("owner"), g("nextReview"), kind === "obligation" ? t("source") : g(kind === "process" ? "process.impactLevel" : "riskCategory")];
  if (full) return <Page type="record" title={title} status={status} facts={facts} plainFacts leadFacts={leadFacts} primaryAction={edit}
    breadcrumbs={<Breadcrumbs label={t("title")}><BreadcrumbItem href={back}>{t(kind)}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem></Breadcrumbs>}>
      {record && <GovernanceOutcome record={record} shared={!onEdit} />}
      {body}
    </Page>;
  return <PeekPanel isOpen title={title} status={status} onClose={onClose} onPrevious={onPrevious} onNext={onNext}
    hasNavigation={hasNavigation} focusKey={id} footer={record && <>
    <Button label={g("openFullRecord")} variant="secondary" href={href} />{edit}
  </>}>{facts}{body}</PeekPanel>;
}
