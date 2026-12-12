import { Badge } from "@astryxdesign/core/Badge";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, isValidElement, type ReactNode } from "react";
import type { OcIconName } from "../icons";
import "../icons";
import "../ui.css";
import { keepWholeUnitsInNode, splitTrailingUnit, useInWideRegister, WHOLE_UNIT_CLASS } from "../wholeUnits";

/**
 * The seven forms a status can take. Every status renders as a tinted Astryx `Badge` carrying its
 * own tone and shape icon so states read apart in greyscale as well as by colour:
 * - `done` and `on`: `success` (check / check badge);
 * - `progress`: `info` (dot);
 * - `attention`: `warning` (triangle);
 * - `failure`: `error` (cross in a circle);
 * - `plain`: `neutral` for state values (Draft, Not active, Superseded, Retired, Ended, Withdrawn,
 *   Disabled, Not connected), or plain non-badge text for non-state values (`appearance="plain"` or
 *   `UNKNOWN_STATUS` / `"Not set"`);
 * - `badge`: explicit badge tone (`success` | `info` | `warning` | `error` | `neutral`).
 */
export type StatusForm = "on" | "plain" | "done" | "progress" | "attention" | "failure" | "badge";

export type BadgeTone = "success" | "info" | "warning" | "error" | "neutral";

export type StatusTextSize = "body" | "supporting";

export type StatusAppearance = "badge" | "plain";

export type StatusDetail = ReactNode | readonly (ReactNode | false | null | undefined)[];

/** Marker class placed on every status `Badge` so `RegisterTable` detects truncation or gap encroachment. */
export const STATUS_BADGE_CLASS = "oc-status-badge";

type MarkIcon = IconName | OcIconName;

type StatusMarkProps = (
  | {
    form: "plain";
    label: ReactNode;
    detail?: StatusDetail;
    /** A plain time state keeps its clock; other plain states use `icon` or default to the dashed circle. */
    icon?: MarkIcon;
  }
  | { form: Exclude<StatusForm, "plain" | "badge">; label: ReactNode; detail?: StatusDetail }
  | { form: "badge"; tone: BadgeTone; label: string; detail?: StatusDetail }
) & {
  /** Text step for supporting detail beside the badge (or inline text when `appearance="plain"`). */
  size?: StatusTextSize;
  /** Render as plain non-badge text for non-state values such as governing dates (`DueText`) or long prose items. */
  appearance?: StatusAppearance;
  /** Separator between the status badge and `detail`. Defaults to `"dot"` (`·`); use `"space"` for `Expired <date>`. */
  detailSeparator?: "dot" | "space";
};

/** A value the client does not know (a newer server, a damaged record) reads as plain "Not available". */
export const UNKNOWN_STATUS = { label: "Not available", form: "plain" } as const;

const PLAIN_NON_STATE_LABELS = new Set<string>([UNKNOWN_STATUS.label, "Not set"]);
const MAX_BADGE_LABEL_LENGTH = 48;

/**
 * Looks a state up in a family's map. A value outside the map returns `fallback` instead of
 * throwing while the screen renders.
 */
export function formOf<T, F = typeof UNKNOWN_STATUS>(
  forms: Readonly<Record<string, T>>,
  value: string,
  fallback: F = UNKNOWN_STATUS as F,
): T | F {
  return Object.hasOwn(forms, value) ? forms[value] as T : fallback;
}

/**
 * Done, attention and failure each have their own shape as well as their own tone (a check, a triangle and a cross in a
 * circle), so they read apart in greyscale and with red-green colour blindness. Done is the bare check, so it does not
 * read like On's check badge.
 */
const GLYPHS = {
  done: { icon: "check", color: "success" },
  attention: { icon: "warning", color: "warning" },
  failure: { icon: "error", color: "error" },
} as const;

function toneOf(props: StatusMarkProps): BadgeTone {
  switch (props.form) {
    case "badge":
      return props.tone;
    case "done":
    case "on":
      return "success";
    case "progress":
      return "info";
    case "attention":
      return "warning";
    case "failure":
      return "error";
    case "plain":
      return "neutral";
  }
}

function badgeIconOf(props: StatusMarkProps): ReactNode {
  if (props.form === "badge") {
    switch (props.tone) {
      case "success":
        return <Icon icon="check" size="xsm" />;
      case "info":
        return <StatusDot variant="accent" label="In progress" aria-hidden />;
      case "warning":
        return <Icon icon="warning" size="xsm" />;
      case "error":
        return <Icon icon="close" size="xsm" />;
      case "neutral":
        return <Icon icon="oc:notRun" size="xsm" />;
    }
  }
  switch (props.form) {
    case "on":
      return <Icon icon="oc:statusOn" size="xsm" />;
    case "done":
      return <Icon icon="check" size="xsm" />;
    case "progress":
      // The app theme draws the accent dot in `currentColor`, so it takes the info badge's strong ink (appearance.tsx).
      return <StatusDot variant="accent" label="In progress" aria-hidden />;
    case "attention":
      return <Icon icon="warning" size="xsm" />;
    case "failure":
      return <Icon icon="error" size="xsm" />;
    case "plain":
      return <Icon icon={props.icon ?? "oc:notRun"} size="xsm" />;
  }
}

function markOf(props: StatusMarkProps) {
  switch (props.form) {
    case "on":
      return <Icon icon="oc:statusOn" size="sm" color="primary" />;
    case "plain":
      return props.icon ? <Icon icon={props.icon} size="sm" color="secondary" /> : null;
    case "progress":
      return <StatusDot variant="accent" label="In progress" aria-hidden />;
    case "done":
    case "attention":
    case "failure":
      return <Icon icon={GLYPHS[props.form].icon} size="sm" color={GLYPHS[props.form].color} />;
    case "badge":
      return null;
  }
}

function canRenderAsBadge(props: StatusMarkProps): boolean {
  if (props.form === "badge") return true;
  if (props.appearance === "plain") return false;
  if (props.form === "plain" && typeof props.label === "string" && PLAIN_NON_STATE_LABELS.has(props.label)) {
    return false;
  }
  if (typeof props.label === "string") return props.label.length <= MAX_BADGE_LABEL_LENGTH;
  if (typeof props.label === "number") return true;
  if (isValidElement(props.label)) return props.label.type === Fragment;
  return false;
}

function normalizeDetails(detail: StatusDetail | undefined): Exclude<ReactNode, boolean | null | undefined>[] {
  const list = Array.isArray(detail) ? detail : [detail];
  return list.filter(
    (item): item is Exclude<ReactNode, boolean | null | undefined> =>
      item !== undefined && item !== null && typeof item !== "boolean" && item !== "",
  );
}

/** The mark stands in a slot one line of the text tall, so it stays beside the first line when the text wraps. */
function Mark(props: StatusMarkProps) {
  const mark = markOf(props);
  return mark ? <span className="oc-status-mark">{mark}</span> : null;
}

/**
 * Draws one status in one of the seven forms. The word is always there; the mark
 * never stands alone. Only the families in this folder use it.
 */
export function StatusMark(props: StatusMarkProps) {
  const inWideRegister = useInWideRegister();
  const size = props.size ?? "body";
  const statusSize = size === "supporting" ? "supporting" : undefined;
  const detailItems = normalizeDetails(props.detail);

  if (canRenderAsBadge(props)) {
    const tone = toneOf(props);
    const badge = (
      <Badge
        variant={tone}
        className={STATUS_BADGE_CLASS}
        icon={badgeIconOf(props)}
        label={props.label}
      />
    );
    if (detailItems.length === 0) {
      return (
        <HStack
          as="span"
          vAlign="center"
          className="oc-status-text"
          data-status-form={props.form}
          data-status-tone={tone}
          data-status-size={statusSize}
        >
          {badge}
        </HStack>
      );
    }
    if (props.detailSeparator === "space") {
      return (
        <HStack
          as="span"
          gap={1.5}
          vAlign="center"
          wrap="wrap"
          className="oc-status-text"
          data-status-form={props.form}
          data-status-tone={tone}
          data-status-size={statusSize}
        >
          {badge}
          {" "}
          {detailItems.map((item, index) => (
            <Text key={index} type={size} color="secondary">
              {inWideRegister ? keepWholeUnitsInNode(item) : item}
            </Text>
          ))}
        </HStack>
      );
    }
    if (props.form === "badge") {
      // `form="badge"` keeps its detail as a fact beside the badge: where it wraps below, `.oc-facts-line` hides the
      // decorative CSS "·" so wrapped detail text never begins with a separator (`ui.css`).
      return (
        <HStack
          as="span"
          vAlign="center"
          wrap="wrap"
          className="oc-status-text oc-facts-line"
          data-status-form="badge"
          data-status-tone={tone}
          data-status-size={statusSize}
        >
          <span className="oc-fact">{badge}</span>
          {detailItems.map((item, index) => (
            <Text key={index} type={size} color="secondary" className="oc-fact">
              {inWideRegister ? keepWholeUnitsInNode(item) : item}
            </Text>
          ))}
        </HStack>
      );
    }
    return (
      <HStack
        as="span"
        gap={1.5}
        vAlign="center"
        wrap="wrap"
        className="oc-status-text"
        data-status-form={props.form}
        data-status-tone={tone}
        data-status-size={statusSize}
      >
        {badge}
        {detailItems.map((item, index) => (
          <Text key={index} type={size} color="secondary">
            <span aria-hidden="true">{" · "}</span>
            {inWideRegister ? keepWholeUnitsInNode(item) : item}
          </Text>
        ))}
      </HStack>
    );
  }

  const muted = props.form !== "attention" && props.form !== "failure";
  const hasDetail = detailItems.length > 0;
  const plainDetail = detailItems.length === 1
    ? detailItems[0]
    : detailItems.map((item, index) => (
      <Fragment key={index}>
        {index > 0 && " · "}
        {item}
      </Fragment>
    ));
  const splitLabel = inWideRegister && hasDetail && typeof props.label === "string" ? splitTrailingUnit(props.label) : null;
  return (
    <HStack
      as="span"
      gap={1.5}
      vAlign="start"
      className="oc-status-text"
      data-status-form={props.form}
      data-status-size={statusSize}
    >
      <Mark {...props} />
      <Text type={size} color={muted ? "secondary" : "primary"}>
        {!inWideRegister ? (
          <>
            {props.label}
            {hasDetail && (
              <Text type={size} color="secondary"> · {plainDetail}</Text>
            )}
          </>
        ) : hasDetail ? (
          splitLabel ? (
            <>
              {splitLabel.head && keepWholeUnitsInNode(splitLabel.head)}
              <span className={WHOLE_UNIT_CLASS}>
                {splitLabel.tail}
                <Text type={size} color="secondary"> ·</Text>
              </span>
              {" "}
              <Text type={size} color="secondary">{keepWholeUnitsInNode(plainDetail)}</Text>
            </>
          ) : (
            <>
              {keepWholeUnitsInNode(props.label)}
              <Text type={size} color="secondary">{"\u00a0· "}{keepWholeUnitsInNode(plainDetail)}</Text>
            </>
          )
        ) : (
          keepWholeUnitsInNode(props.label)
        )}
      </Text>
    </HStack>
  );
}
