import { Trans, useTranslation } from "react-i18next";
import { Avatar } from "@astryxdesign/core/Avatar";
import { IconButton } from "@astryxdesign/core/IconButton";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import type { ReactNode } from "react";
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

export function WorkList(props: { "aria-labelledby": string; "aria-busy"?: boolean; children: ReactNode }) {
  return <div className="work-list" aria-busy={props["aria-busy"]}><Rows {...props} /></div>;
}

type WorkListRowProps = {
  titleId: string;
  title: string;
  detail?: string | null;
  mark?: string;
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
  titleId, title, detail, mark, href, isCurrent, onActivate, kind, due, since, late,
  owner, ownerLabel, needsOwner, onComplete, onSelect, selected = false, bulk,
}: WorkListRowProps) {
  const { t } = useTranslation("workspace-admin");
  // Reuse the title trigger so the menu follows the same link, peek or drawer and focus path.
  const open = () => document.getElementById(titleId)?.click();
  const label = detail ? t("myWork.row.detail", { title, detail }) : title;
  return (
    <ListRow
      titleId={titleId}
      title={(
        <span className="work-title" title={label}>
          {mark ? <Mark inline kind="connector" id={mark}>{title}</Mark> : title}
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
                {late && <><Icon icon="oc:periodOpen" size="sm" /><VisuallyHidden>{t("myWork.group.overdue")}{" "}</VisuallyHidden></>}
                <DateText value={due} />
              </UrgencyText>
            ) : since ? <Trans ns="workspace-admin" i18nKey="myWork.date.sinceOn" components={{ date: <DateText value={since} /> }} /> : null}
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
