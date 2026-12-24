import { FittingStatus, type StatusSymbol } from "./FittingStatus";
import { Badge } from "@astryxdesign/core/Badge";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { Children, Fragment, isValidElement, type ReactNode } from "react";
import { translate as commonText } from "../../i18n/common";
import { DateText } from "../DateText";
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
 *   Disabled, Not connected), or plain non-badge text for non-state values (`appearance="plain"`,
 *   `UNKNOWN_STATUS`, `"Not set"`, `"Unknown member"`, or `"Former member"`);
 * - `badge`: explicit badge tone (`success` | `info` | `warning` | `error` | `neutral` | `gap`). `gap` is a check
 *   with insufficient evidence: blue tinted with a document-and-question icon, so it never reads as `warning`.
 *
 * Governing dates paired with a lifecycle label (`<>{label} <DateText ... /></>`) render outside
 * the tinted badge as plain supporting text.
 */
export type StatusForm = "on" | "plain" | "done" | "progress" | "attention" | "failure" | "badge";

export type BadgeTone = "success" | "info" | "warning" | "error" | "neutral" | "gap";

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
  | {
    form: "badge";
    tone: BadgeTone;
    label: string;
    detail?: StatusDetail;
    /** The label names a level (a risk's rating, a severity) and not a state: the level's glyph takes the place of the tone's. */
    level?: "low" | "medium" | "high" | "critical";
  }
) & {
  /** Only unambiguous states may use a symbol in a constrained phone layout. */
  symbol?: StatusSymbol;
  /** Text step for supporting detail beside the badge (or inline text when `appearance="plain"`). */
  size?: StatusTextSize;
  /** Render as plain non-badge text for non-state values such as governing dates (`DueText`) or long prose items. */
  appearance?: StatusAppearance;
  /** Separator between the status badge and `detail`. Defaults to `"dot"` (`·`); use `"space"` for `Expired <date>`. */
  detailSeparator?: "dot" | "space";
};

/** A value the client does not know (a newer server, a damaged record) reads as plain "Not available". */
export const UNKNOWN_STATUS: { readonly label: string; readonly form: "plain" } = {
  get label() { return commonText("status.unknown"); },
  form: "plain",
};

const LEVEL_GLYPHS = { low: "oc:glyphLevelLow", medium: "oc:glyphLevelMedium", high: "oc:glyphLevelHigh", critical: "oc:glyphLevelCritical" } as const;

const PLAIN_NON_STATE_KEYS = ["unknown", "notSet", "unknownMember", "formerMember"] as const;

/** Words that fill an empty slot rather than name a state, in English and in the language shown. */
function isPlainNonState(label: string): boolean {
  return PLAIN_NON_STATE_KEYS.some((key) => label === commonText(`status.${key}`) || label === commonText(`status.${key}`, { lng: "en" }));
}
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
  done: { icon: "oc:glyphDone", color: "success" },
  attention: { icon: "oc:glyphAttention", color: "warning" },
  failure: { icon: "oc:glyphFailure", color: "error" },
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

/**
 * A quiet chip (`info`, `neutral`) is uncoloured and its icon carries the hue: a blue dot, a grey dashed circle. A good
 * chip (`success`, a green check) and a loud chip (`warning`, `error`) are tinted and the icon takes the text's ink, so
 * each reads as one shape (`badgeComponents` in `appearance.tsx`).
 */
function badgeIconOf(props: StatusMarkProps): ReactNode {
  if (props.form === "badge") {
    const size = props.appearance === "plain" ? "sm" : "xsm";
    if (props.level) return <Icon icon={LEVEL_GLYPHS[props.level]} size={size} />;
    switch (props.tone) {
      case "success":
        return <Icon icon="oc:glyphDone" size={size} color="success" />;
      case "info":
        return <Icon icon="oc:glyphProgress" size="xsm" />;
      case "warning":
        return <Icon icon="oc:glyphAttention" size={size} />;
      case "error":
        return <Icon icon="oc:glyphFailure" size={size} />;
      case "neutral":
        return <Icon icon="oc:glyphIdle" size={size} color="secondary" />;
      case "gap":
        return <Icon icon="oc:glyphGap" size={size} />;
    }
  }
  switch (props.form) {
    case "on":
      return <Icon icon="oc:glyphDone" size="xsm" color="success" />;
    case "done":
      return <Icon icon="oc:glyphDone" size="xsm" color="success" />;
    case "progress":
      // The app theme draws the accent dot in `--color-icon-info` (appearance.tsx).
      return <Icon icon="oc:glyphProgress" size="xsm" />;
    case "attention":
      return <Icon icon="oc:glyphAttention" size="xsm" />;
    case "failure":
      return <Icon icon="oc:glyphFailure" size="xsm" />;
    case "plain":
      return <Icon icon={props.icon ?? "oc:glyphIdle"} size="xsm" color="secondary" />;
  }
}

function markOf(props: StatusMarkProps) {
  switch (props.form) {
    case "on":
      return <Icon icon="oc:statusOn" size="sm" color="primary" />;
    case "plain":
      return props.icon ? <Icon icon={props.icon} size="sm" color="secondary" /> : null;
    case "progress":
      return <Icon icon="oc:glyphProgress" size="sm" />;
    case "done":
    case "attention":
    case "failure":
      return <Icon icon={GLYPHS[props.form].icon} size="sm" color={GLYPHS[props.form].color} />;
    case "badge":
      return props.appearance === "plain" ? badgeIconOf(props) : null;
  }
}

function isPlainNonStateLabel(label: ReactNode): boolean {
  return typeof label === "string" && isPlainNonState(label);
}

/**
 * Splits a `<>{stateLabel} <DateText ... /></>` fragment (such as `LifecycleText` with `date=`)
 * so the state word renders in the tinted badge and the governing date stays plain text outside it.
 */
function splitDateFragmentLabel(label: ReactNode): { badgeLabel: string; dateNode: ReactNode } | null {
  if (!isValidElement<{ children?: ReactNode }>(label) || label.type !== Fragment) return null;
  const parts = Children.toArray(label.props.children).filter(
    (part) => !(typeof part === "string" && part.trim() === ""),
  );
  if (parts.length !== 2) return null;
  const [first, second] = parts;
  if (typeof first !== "string") return null;
  const trimmed = first.trim();
  if (!trimmed || trimmed.length > MAX_BADGE_LABEL_LENGTH || isPlainNonState(trimmed)) return null;
  if (!isValidElement(second) || second.type !== DateText) return null;
  return { badgeLabel: trimmed, dateNode: second };
}

function canRenderAsBadge(props: StatusMarkProps): boolean {
  if (props.appearance === "plain") return false;
  if (props.form === "badge") return !isPlainNonStateLabel(props.label);
  if (isPlainNonStateLabel(props.label)) return false;
  if (typeof props.label === "string") return props.label.length <= MAX_BADGE_LABEL_LENGTH;
  if (typeof props.label === "number") return true;
  return splitDateFragmentLabel(props.label) !== null;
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
 * Draws one status. A family can opt a familiar state into a compact phone symbol.
 */
export function StatusMark(props: StatusMarkProps) {
  const inWideRegister = useInWideRegister();
  const size = props.size ?? "body";
  const statusSize = size === "supporting" ? "supporting" : undefined;
  const detailItems = normalizeDetails(props.detail);

  if (canRenderAsBadge(props)) {
    const tone = toneOf(props);
    const splitDate = splitDateFragmentLabel(props.label);
    const labelledBadge = (
      <Badge
        variant={tone === "gap" ? "neutral" : tone}
        className={[
          STATUS_BADGE_CLASS,
          tone === "gap" && "oc-status-badge-gap",
          props.form === "badge" && props.level && "oc-status-badge-level",
        ].filter(Boolean).join(" ")}
        icon={badgeIconOf(props)}
        label={splitDate ? splitDate.badgeLabel : props.label}
      />
    );
    const badge = props.symbol && typeof props.label === "string" && !detailItems.length
      && (tone === "success" || tone === "neutral") ? (
      <FittingStatus symbol={props.symbol} label={props.label}>{labelledBadge}</FittingStatus>
    ) : labelledBadge;
    const dateText = splitDate ? (
      <Text type={size} color="secondary">
        {inWideRegister ? keepWholeUnitsInNode(splitDate.dateNode) : splitDate.dateNode}
      </Text>
    ) : null;
    if (detailItems.length === 0) {
      if (dateText) {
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
            {dateText}
          </HStack>
        );
      }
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
          {dateText && (
            <>
              {" "}
              {dateText}
            </>
          )}
          {" "}
          {detailItems.map((item, index) => (
            <Text key={index} type={size} color="secondary">
              {inWideRegister ? keepWholeUnitsInNode(item) : item}
            </Text>
          ))}
        </HStack>
      );
    }
    // Detail facts sit beside the badge in `.oc-status-facts`: on one line "·" sits centered in the slot,
    // and where a detail wraps below the badge its leading slot is clipped by `overflow: hidden` (`ui.css`).
    // `form="badge"` keeps its separator purely decorative via CSS `::before` so wrapped detail text never
    // carries a leading `·` in `textContent`; the other forms keep `.oc-fact-mark` for text queries.
    const includeDotText = props.form !== "badge";
    const leadFact = dateText ? (
      <HStack as="span" gap={1.5} vAlign="center" wrap="wrap">
        {badge}
        {" "}
        {dateText}
      </HStack>
    ) : badge;
    return (
      <HStack
        as="span"
        vAlign="center"
        wrap="wrap"
        className="oc-status-text oc-status-facts"
        data-status-form={props.form}
        data-status-tone={tone}
        data-status-size={statusSize}
      >
        <span className="oc-status-fact">{leadFact}</span>
        {detailItems.map((item, index) => (
          <Text key={index} type={size} color="secondary" className="oc-status-fact">
            {includeDotText && <span className="oc-fact-mark" aria-hidden="true">{" · "}</span>}
            {inWideRegister ? keepWholeUnitsInNode(item) : item}
          </Text>
        ))}
      </HStack>
    );
  }

  const nonStatePlain = isPlainNonStateLabel(props.label);
  const muted = nonStatePlain || (props.form !== "attention" && props.form !== "failure");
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
      data-status-form={nonStatePlain ? "plain" : props.form}
      data-status-size={statusSize}
    >
      {!nonStatePlain && <Mark {...props} />}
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
