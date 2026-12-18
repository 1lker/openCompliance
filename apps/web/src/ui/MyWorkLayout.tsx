import { Trans, useTranslation } from "react-i18next";
import { Avatar } from "@astryxdesign/core/Avatar";
import { IconButton } from "@astryxdesign/core/IconButton";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import {
  AtSign, Building2, Bug, CalendarCheck, CircleAlert, CircleCheck, ClipboardCheck, ClipboardList, FileText, FileUp,
  Gavel, GitPullRequest, GraduationCap, IdCard, ListChecks, Plug, ShieldAlert, ShieldCheck, Siren, Target, Wrench,
  type LucideIcon,
  UserMinus,
} from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { memberLabel } from "../members/memberText";
import { DateText } from "./DateText";
import { formatCount } from "./format";
import { ListRow, RowHoverActions, Rows, UrgencyText } from "./layout";
import { Mark } from "./marks/Mark";
import { Person, type PersonRecord } from "./Person";
import "../my-work/work.css";

export function WorkToolbar({ children }: { children: ReactNode }) {
  return <div className="work-toolbar">{children}</div>;
}

type Segment = { label: string; count: number; active: boolean; tooltip: string; toggle: () => void };

export function WorkSegments({ items }: { items: Segment[] }) {
  const { t } = useTranslation("workspace-admin");
  return (
    <div className="work-segments" role="group" aria-label={t("myWork.filters.byUrgency")}>
      {items.map(({ label, count, active, tooltip, toggle }) => (
        <button key={label} type="button" title={tooltip} aria-pressed={active} onClick={toggle}>
          {label} <span>{formatCount(count)}</span>
        </button>
      ))}
    </div>
  );
}

/** One glyph per family of work, so a long queue can be scanned by what each row is. */
const WORK_GLYPHS: Record<string, LucideIcon> = {
  control_review: ShieldCheck, control_owner: ShieldCheck,
  evidence_request: FileUp, setup_evidence: FileUp,
  remediation_task: Wrench, corrective_action: Wrench,
  exception_decision: Gavel, expired_exception: Gavel,
  policy_acknowledgement: FileText, policy_approval: FileText, setup_policy: FileText,
  policy_acknowledgements_overdue: FileText, policy_acknowledgement_renewal: FileText,
  finding: Bug, engagement: ClipboardList, review_follow_up: ClipboardList,
  vendor_review: Building2, vendor_certificate: Building2, vendor_agreement_renewal: Building2,
  failed_check: CircleAlert, insufficient_evidence: CircleAlert, connector_attention: Plug,
  risk_owner: Target, risk_acceptance_decision: Target, risk_acceptance_review: Target, risk_owner_acceptance: Target,
  management_review: CalendarCheck, internal_audit: ClipboardCheck, setup_step: ListChecks,
  processing_activity: IdCard, data_subject_request: IdCard, vulnerability: ShieldAlert,
  change_record: GitPullRequest, security_incident: Siren, incident_follow_up: Siren,
  training: GraduationCap, mention: AtSign, ad_hoc_task: CircleCheck, offboarding_overdue: UserMinus,
};

/** The queue's groups, one under the other. */
export function WorkGroups({ children }: { children: ReactNode }) {
  return <div className="work-groups">{children}</div>;
}

export type WorkGroupTone = "danger" | "attention" | "neutral";

/**
 * One urgency group of the queue: a quiet band that stays at the top of the list while its rows scroll, with a dot in
 * the group's tone, the title, its count, and the chevron that folds the rows away. The band holds the group's
 * select-all box in the same slot as the row checkboxes.
 */
export function WorkGroup({ title, headingId, tone = "neutral", count, meta, selection, startsFolded = false, children }: {
  title: string;
  headingId: string;
  tone?: WorkGroupTone;
  count?: ReactNode;
  meta?: ReactNode;
  selection?: ReactNode;
  /** Whether the rows start folded away; the band, its title and count stay. */
  startsFolded?: boolean;
  children?: ReactNode;
}) {
  const { t } = useTranslation("workspace-admin");
  const [isOpen, setIsOpen] = useState(!startsFolded);
  const bodyId = useId();
  return (
    <section className="work-group" aria-labelledby={headingId}>
      <div className="work-group-band">
        {selection !== undefined && <span className="work-group-select">{isOpen ? selection : null}</span>}
        <IconButton
          variant="ghost"
          size="sm"
          label={t(isOpen ? "myWork.group.collapse" : "myWork.group.expand", { title })}
          aria-expanded={isOpen}
          aria-controls={bodyId}
          icon={<Icon icon={isOpen ? "chevronDown" : "chevronRight"} size="sm" color="secondary" />}
          onClick={() => setIsOpen(!isOpen)}
        />
        <span className="work-group-dot" data-tone={tone} aria-hidden="true" />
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
  mark?: string;
  /** The row's kind of work, which picks its glyph when it has no connector mark. */
  glyph?: string;
  /** How late the row is ("10 days late"), shown before its due date. */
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
  titleId, title, detail, mark, glyph, lateness, tally, href, isCurrent, onActivate, kind, due, since, late,
  owner, ownerLabel, needsOwner, onComplete, onSelect, selected = false, bulk,
}: WorkListRowProps) {
  const { t } = useTranslation("workspace-admin");
  // Reuse the title trigger so the menu follows the same link, peek or drawer and focus path.
  const open = () => document.getElementById(titleId)?.click();
  const label = detail ? t("myWork.row.detail", { title, detail }) : title;
  const Glyph = glyph ? WORK_GLYPHS[glyph] ?? CircleCheck : null;
  return (
    <ListRow
      titleId={titleId}
      title={(
        <span className="work-title" title={label}>
          {mark ? <Mark inline kind="connector" id={mark}>{title}</Mark> : (
            <>
              {Glyph && <span className="work-glyph" aria-hidden="true"><Glyph size={16} strokeWidth={1.75} /></span>}
              <span className="work-name">{title}</span>
            </>
          )}
          {detail && <span className="work-detail">{detail}</span>}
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
          <span className="work-date" title={late ? t("myWork.group.overdue") : due ? t("myWork.date.due") : since ? t("myWork.date.waitingSince") : undefined}>
            {due ? (
              <UrgencyText tone={late ? "danger" : "neutral"}>
                {late && (lateness
                  ? <span className="work-late">{lateness}</span>
                  : <VisuallyHidden>{t("myWork.group.overdue")}{" "}</VisuallyHidden>)}
                <DateText value={due} />
              </UrgencyText>
            ) : since ? <Trans ns="workspace-admin" i18nKey="myWork.date.sinceOn" components={{ date: <DateText value={since} /> }} /> : tally ?? null}
          </span>
          {needsOwner ? (
            <span className="work-unassigned"><Person person={null} size="supporting" emptyLabel={t("myWork.scope.no_owner")} /></span>
          ) : (
            <span className="work-owner" title={ownerLabel} role="img" aria-label={ownerLabel}>
              {owner ? <Avatar name={memberLabel(owner)} size="xsm" tooltip={false} aria-hidden />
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
