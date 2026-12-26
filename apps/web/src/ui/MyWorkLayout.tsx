import { Trans, useTranslation } from "react-i18next";
import { IconButton } from "@astryxdesign/core/IconButton";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Icon } from "@astryxdesign/core/Icon";
import { PersonAvatar } from "./PersonAvatar";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import {
  AtSign, Building2, Bug, CalendarCheck, CircleAlert, CircleCheck, ClipboardCheck, ClipboardList, FileText, FileUp,
  Gavel, GitPullRequest, GraduationCap, IdCard, Laptop, ListChecks, MessageCircleQuestion, Plug, Scale, ShieldAlert, ShieldCheck, Siren, Target, Wrench,
  type LucideIcon,
  UserCheck, UserMinus, UserPlus,
} from "lucide-react";
import { useId, type ReactNode } from "react";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { memberLabel } from "../members/memberText";
import { DateText } from "./DateText";
import { ListRow, RowHoverActions, Rows, UrgencyText } from "./layout";
import { GroupMark } from "./layout/GroupMark";
import { MarkEmblem } from "./marks/Mark";
import { Person, type PersonRecord } from "./Person";
import "../my-work/work.css";

export function WorkToolbar({ children }: { children: ReactNode }) {
  return <div className="work-toolbar">{children}</div>;
}

/** One glyph per family of work, so a long queue can be scanned by what each row is. */
const WORK_GLYPHS: Record<string, LucideIcon> = {
  control_review: ShieldCheck, control_owner: ShieldCheck,
  evidence_request: FileUp, setup_evidence: FileUp,
  remediation_task: Wrench, corrective_action: Wrench,
  exception_decision: Gavel, expired_exception: Gavel,
  policy_exception_decision: FileText, policy_exception_ending: FileText,
  policy_acknowledgement: FileText, policy_approval: FileText, setup_policy: FileText,
  policy_acknowledgements_overdue: FileText, policy_acknowledgement_renewal: FileText,
  finding: Bug, engagement: ClipboardList, review_follow_up: ClipboardList,
  vendor_review: Building2, vendor_certificate: Building2, vendor_agreement_renewal: Building2,
  vendor_signal_change: Building2,
  failed_check: CircleAlert, insufficient_evidence: CircleAlert, connector_attention: Plug,
  risk_owner: Target, risk_acceptance_decision: Target, risk_acceptance_review: Target, risk_review: Target, risk_owner_acceptance: Target,
  management_review: CalendarCheck, internal_audit: ClipboardCheck, setup_step: ListChecks,
  processing_activity: IdCard, data_subject_request: IdCard, vulnerability: ShieldAlert,
  change_record: GitPullRequest, security_incident: Siren, incident_report: Siren, incident_follow_up: Siren,
  training: GraduationCap, device_statement: Laptop, mention: AtSign, ad_hoc_task: CircleCheck, offboarding_overdue: UserMinus, access_review: UserCheck,
  new_hire_step: UserPlus, leaver_membership: UserMinus,
  audit_request: MessageCircleQuestion,
  evidence_review: FileUp, change_approval: GitPullRequest, vulnerability_decision: ShieldAlert,
  risk_treatment_item: Target, policy_review: FileText, policy_publication: FileText, policy_changes: FileText, document_signature: FileText,
  ai_system_review: Scale, obligation_review: Scale, process_review: Scale, privacy_approval: IdCard, dpia_review: IdCard, transfer_assessment_review: IdCard, management_review_action: CalendarCheck,
};

/**
 * The families whose tile carries a tint, by hue. None is a status hue (red, amber, green), so a tile never reads as a
 * result; a kind that is about something wrong stays neutral and lets its date or badge say so.
 */
const WORK_TINTS: Record<string, "violet" | "blue" | "teal" | "pink"> = {
  control_review: "violet", control_owner: "violet",
  evidence_request: "blue", setup_evidence: "blue",
  policy_acknowledgement: "teal", policy_approval: "teal", setup_policy: "teal",
  policy_acknowledgements_overdue: "teal", policy_acknowledgement_renewal: "teal",
  engagement: "blue", review_follow_up: "blue", audit_request: "blue", management_review: "blue", internal_audit: "blue",
  processing_activity: "pink", data_subject_request: "pink", offboarding_overdue: "pink", training: "pink", device_statement: "pink",
  access_review: "pink", new_hire_step: "pink", leaver_membership: "pink",
  remediation_task: "teal", corrective_action: "teal",
  vulnerability: "violet", risk_owner: "violet", risk_acceptance_decision: "violet",
  risk_acceptance_review: "violet", risk_review: "violet", risk_owner_acceptance: "violet",
  risk_treatment_item: "violet", vulnerability_decision: "violet", evidence_review: "blue", policy_review: "teal", policy_publication: "teal", policy_changes: "teal", policy_exception_decision: "teal", policy_exception_ending: "teal", document_signature: "teal",
  privacy_approval: "pink", dpia_review: "pink", transfer_assessment_review: "pink", management_review_action: "blue",
};

/** The glyph of one kind of work, without the tile. */
export function workGlyph(kind: string): LucideIcon {
  return WORK_GLYPHS[kind] ?? CircleCheck;
}

/** Use the same work-kind mark in the Home queue and My work. */
export function WorkGlyph({ kind }: { kind: string }) {
  const Glyph = workGlyph(kind);
  return <span className="oc-kind-tile" data-tint={WORK_TINTS[kind]}><Glyph size={16} strokeWidth={2} aria-hidden="true" /></span>;
}

/** The queue's groups, one under the other. */
export function WorkGroups({ children }: { children: ReactNode }) {
  return <div className="work-groups">{children}</div>;
}

export type WorkGroupTone = "danger" | "attention" | "neutral";

/**
 * One urgency group of the queue: a heading on the content edge that stays at the top of the list while its rows
 * scroll, in the order of every group heading (`RowSection`): the chevron that folds the rows away, the group's mark, its
 * title and count. A group whose rows can be selected starts with its select-all box, over the place the row checkboxes
 * take while rows are being selected.
 */
export function WorkGroup({ title, headingId, tone = "neutral", count, meta, selection, isOpen, onOpenChange, children }: {
  title: string;
  headingId: string;
  tone?: WorkGroupTone;
  count?: ReactNode;
  meta?: ReactNode;
  selection?: ReactNode;
  /** Whether the rows are visible; the band, its title and count stay. */
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
  children?: ReactNode;
}) {
  const { t } = useTranslation("workspace-admin");
  const bodyId = useId();
  return (
    <section className="work-group" aria-labelledby={headingId}>
      <div className="work-group-band">
        {isOpen && selection && <span className="work-group-select">{selection}</span>}
        <IconButton
          variant="ghost"
          size="sm"
          label={t(isOpen ? "myWork.group.collapse" : "myWork.group.expand", { title })}
          aria-expanded={isOpen}
          aria-controls={bodyId}
          icon={<Icon icon={isOpen ? "chevronDown" : "chevronRight"} size="sm" color="secondary" />}
          onClick={() => onOpenChange(!isOpen)}
        />
        <GroupMark tone={tone} />
        <h2 className="work-group-title" id={headingId} tabIndex={-1}>{title}</h2>
        {count !== undefined && <span className="work-group-count">{count}</span>}
        {meta !== undefined && <span className="work-group-meta">{meta}</span>}
      </div>
      <div id={bodyId} className="work-group-body" hidden={!isOpen}>{children}</div>
    </section>
  );
}

export function WorkList(props: { "aria-labelledby": string; "aria-busy"?: boolean; children: ReactNode }) {
  return <div className="work-list" aria-busy={props["aria-busy"]}><Rows {...props} /></div>;
}

type WorkListRowProps = {
  titleId: string;
  title: string;
  detail?: string | null;
  /** The whole line behind a shortened `detail`, for the row's tooltip. */
  detailHint?: string | null;
  mark?: string;
  /** The row's kind of work, which picks its glyph when it has no connector mark. */
  glyph?: string;
  /** How late the row is ("10 days late"): the due date's tooltip and what a screen reader hears before it. */
  lateness?: string | null;
  /** What a row that stands for several records counts ("9 checks"), shown where a single record shows its date. */
  tally?: string;
  href?: string;
  isCurrent: boolean;
  onActivate?: () => void;
  kind: ReactNode;
  due?: string | null;
  since?: string | null;
  late?: boolean;
  owner?: PersonRecord | null;
  ownerLabel: string;
  needsOwner?: boolean;
  onComplete?: () => void;
  onSelect?: () => void;
  selected?: boolean;
  bulk?: boolean;
};

export function WorkListRow({
  titleId, title, detail, detailHint = detail, mark, glyph, lateness, tally, href, isCurrent, onActivate, kind, due, since, late,
  owner, ownerLabel, needsOwner, onComplete, onSelect, selected = false, bulk,
}: WorkListRowProps) {
  const { t } = useTranslation("workspace-admin");
  // Reuse the title trigger so the menu follows the same link, peek or drawer and focus path.
  const open = () => document.getElementById(titleId)?.click();
  const label = detail ? t("myWork.row.detail", { title, detail: detailHint }) : title;
  return (
    <ListRow
      titleId={titleId}
      title={(
        <span className="work-title" title={label}>
          {mark ? <span className="work-mark"><MarkEmblem kind="connector" id={mark} /></span>
            : glyph && <span className="work-glyph"><WorkGlyph kind={glyph} /></span>}
          <span className="work-text">
            <span className="work-name">{title}</span>
            {detail && <span className="work-detail">{detail}</span>}
          </span>
        </span>
      )}
      href={href}
      onActivate={onActivate}
      isCurrent={isCurrent}
      selection={bulk && onSelect ? (
        <CheckboxInput label={t("myWork.row.select", { title })} isLabelHidden value={selected} onChange={onSelect} />
      ) : onComplete ? (
        <IconButton
          variant="ghost"
          label={t("myWork.row.complete", { title })}
          icon={<Icon icon="oc:notRun" />}
          onClick={onComplete}
        />
      ) : null}
      status={(
        <>
          {typeof kind === "string" ? (
            <span className="work-kind" title={kind}>{kind}</span>
          ) : (
            <span className="work-status">{kind}</span>
          )}
          <span className="work-date" title={late ? lateness ?? t("myWork.group.overdue") : due ? t("myWork.date.due") : since ? t("myWork.date.waitingSince") : undefined}>
            {due ? (
              <UrgencyText tone={late ? "danger" : "neutral"}>
                {/* The date column says it once, in the danger ink; how late it is stays in the tooltip and is read out. */}
                {late && <VisuallyHidden>{lateness ?? t("myWork.group.overdue")}{" "}</VisuallyHidden>}
                <DateText value={due} />
              </UrgencyText>
            ) : since ? <Trans ns="workspace-admin" i18nKey="myWork.date.sinceOn" components={{ date: <DateText value={since} /> }} /> : tally ?? null}
          </span>
          {needsOwner ? (
            <span className="work-unassigned"><Person person={null} size="supporting" emptyLabel={t("myWork.scope.no_owner")} /></span>
          ) : (
            <span className="work-owner" title={ownerLabel} role="img" aria-label={ownerLabel}>
              {owner ? <PersonAvatar name={memberLabel(owner)} />
                : <Icon icon="oc:members" size="sm" />}
              <span>{ownerLabel}</span>
            </span>
          )}
          <RowHoverActions>
            <MoreMenu
              label={t("myWork.row.actions", { title })}
              items={[
                { label: t("myWork.row.open"), onClick: open },
                ...(onSelect ? [{ label: selected ? t("myWork.row.unselect") : t("myWork.row.selectBulk"), onClick: onSelect }] : []),
              ]}
            />
          </RowHoverActions>
        </>
      )}
    />
  );
}
