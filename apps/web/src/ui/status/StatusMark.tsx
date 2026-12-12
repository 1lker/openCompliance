import { Badge } from "@astryxdesign/core/Badge";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { OcIconName } from "../icons";
import "../icons";
import "../ui.css";
import { keepWholeUnitsInNode, splitTrailingUnit, useInWideRegister, WHOLE_UNIT_CLASS } from "../wholeUnits";

/**
 * The seven forms a status can take. The form follows what the reader must notice:
 * - `on`: a fact that is only in effect, not the good answer to a judgement (the check badge in the primary ink, muted word);
 * - `plain`: off, not yet, ended, a category value, or a conclusion the product does not judge (muted word, no mark);
 * - `done`: a good outcome that asks nothing, finished work or the good side of a judgement such as in force, encrypted or connected (the success check, muted word);
 * - `progress`: work under way or waiting on someone (the dot in the primary ink, muted word);
 * - `attention`: someone must act (the warning triangle);
 * - `failure`: something failed and someone must act (the error cross);
 * - `badge`: a value the reader must notice (DESIGN.md 2.3): a tinted badge with its icon.
 */
export type StatusForm = "on" | "plain" | "done" | "progress" | "attention" | "failure" | "badge";

export type BadgeTone = "error" | "warning";

export type StatusTextSize = "body" | "supporting";

type MarkIcon = IconName | OcIconName;

type StatusMarkProps = (
  | {
    form: "plain";
    label: ReactNode;
    detail?: ReactNode;
    /** A plain time state keeps its clock; every other plain state has no mark. */
    icon?: MarkIcon;
  }
  | { form: Exclude<StatusForm, "plain" | "badge">; label: ReactNode; detail?: ReactNode }
  | { form: "badge"; tone: BadgeTone; label: string; detail?: ReactNode }
) & {
  /** Text step for the status word and its mark slot. Defaults to body (14 px); use `"supporting"` (12 px) inside a supporting line. */
  size?: StatusTextSize;
};

/** A value the client does not know (a newer server, a damaged record) reads as plain "Not available". */
export const UNKNOWN_STATUS = { label: "Not available", form: "plain" } as const;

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

const BADGE_ICONS: Record<BadgeTone, MarkIcon> = { error: "close", warning: "warning" };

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

function markOf(props: StatusMarkProps) {
  switch (props.form) {
    case "on":
      return <Icon icon="oc:statusOn" size="sm" color="primary" />;
    case "plain":
      return props.icon ? <Icon icon={props.icon} size="sm" color="secondary" /> : null;
    case "progress":
      // The app theme draws the accent dot in the primary ink, so it never takes an accent hue (appearance.tsx).
      return <StatusDot variant="accent" label="In progress" aria-hidden />;
    case "done":
    case "attention":
    case "failure":
      return <Icon icon={GLYPHS[props.form].icon} size="sm" color={GLYPHS[props.form].color} />;
    case "badge":
      return null;
  }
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
  if (props.form === "badge") {
    // The detail is a fact beside the badge: where it wraps below the badge, its line does not begin with "·" (ui.css).
    return (
      <HStack
        as="span"
        vAlign="center"
        wrap="wrap"
        className="oc-status-text oc-facts-line"
        data-status-form="badge"
        data-status-tone={props.tone}
        data-status-size={statusSize}
      >
        <span className="oc-fact">
          <Badge variant={props.tone} icon={<Icon icon={BADGE_ICONS[props.tone]} size="sm" />} label={props.label} />
        </span>
        {props.detail !== undefined && props.detail !== null && props.detail !== false && (
          <Text type={size} color="secondary" className="oc-fact">
            {inWideRegister ? keepWholeUnitsInNode(props.detail) : props.detail}
          </Text>
        )}
      </HStack>
    );
  }
  const muted = props.form !== "attention" && props.form !== "failure";
  const hasDetail = props.detail !== undefined && props.detail !== null && props.detail !== false;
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
              <Text type={size} color="secondary"> · {props.detail}</Text>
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
              <Text type={size} color="secondary">{keepWholeUnitsInNode(props.detail)}</Text>
            </>
          ) : (
            <>
              {keepWholeUnitsInNode(props.label)}
              <Text type={size} color="secondary">{"\u00a0· "}{keepWholeUnitsInNode(props.detail)}</Text>
            </>
          )
        ) : (
          keepWholeUnitsInNode(props.label)
        )}
      </Text>
    </HStack>
  );
}
