import { Code } from "@astryxdesign/core/Code";
import { Field } from "@astryxdesign/core/Field";
import { HStack } from "@astryxdesign/core/HStack";
import { useAnnounce, useClipboard } from "@astryxdesign/core/hooks";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { StackItem } from "@astryxdesign/core/Stack";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, useEffect, useId, useRef, useState, type Ref } from "react";
import { useTranslation } from "react-i18next";
import { BreakAtSeparators } from "./BreakAtSeparators";

export type OneTimeValueFieldProps = {
  /** The one-time value shown for copying; stays in memory only and never enters storage or toasts. */
  value: string;
  /** Visible and accessible group label for the field. */
  label: string;
  /** Accessible label and default tooltip for the copy button. */
  copyLabel: string;
  /** Screen-reader announcement when copying succeeds. */
  copiedAnnouncement: string;
  /** Error message shown in the detached FieldStatus and re-announced on repeated copy failures. */
  copyFailedMessage: string;
  /** Optional ref for the copy button so an enclosing Dialog can focus it after its opening effect. */
  copyButtonRef?: Ref<HTMLButtonElement>;
};

/** Several codes in one value: the line breaks between two codes and never inside one. */
function WholeWords({ value }: { value: string }) {
  return value.split(" ").map((word, index) => (
    <Fragment key={word}>
      {index > 0 && " "}
      <span className="oc-one-time-value-word">{word}</span>
    </Fragment>
  ));
}

/**
 * DESIGN.md pattern 12: shared copyable one-time secret field. Renders the value inside a valid
 * `role="group"` labelled by the `Field` (never placing `aria-label`/`aria-labelledby` on `<code>`),
 * draws the value as a filled, borderless field with its copy button inside it (inputs.md), breaks only at
 * separators so triple-click selection stays intact, verifies `useClipboard().copy`
 * before claiming success, reports failures via detached error `FieldStatus` plus repeated assertive
 * announcements, and clears the error once a retry succeeds.
 */
export function OneTimeValueField({
  value,
  label,
  copyLabel,
  copiedAnnouncement,
  copyFailedMessage,
  copyButtonRef,
}: OneTimeValueFieldProps) {
  const { t } = useTranslation("common");
  const { copy, isCopied } = useClipboard({ announce: copiedAnnouncement });
  const announce = useAnnounce();
  const [copyFailed, setCopyFailed] = useState(false);
  const mounted = useRef(true);
  const fieldId = useId();
  const labelId = useId();
  const statusId = useId();

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  async function handleCopy() {
    const copied = await copy(value);
    if (!mounted.current) return;
    if (copied) {
      setCopyFailed(false);
    } else {
      if (copyFailed) announce(copyFailedMessage, "assertive");
      setCopyFailed(true);
    }
  }

  return (
    <Field
      label={label}
      inputID={fieldId}
      labelID={labelId}
      isGroupLabel
      status={copyFailed ? { type: "error", message: copyFailedMessage, messageID: statusId } : undefined}
      statusVariant="detached"
    >
      <HStack gap={2} vAlign="center" className="oc-one-time-value">
        <StackItem size="fill">
          <VStack role="group" aria-labelledby={labelId} aria-describedby={copyFailed ? statusId : undefined}>
            <Code className="oc-break-at-separators">{value.includes(" ") ? <WholeWords value={value} /> : <BreakAtSeparators value={value} />}</Code>
          </VStack>
        </StackItem>
        <StackItem size="static">
          <IconButton
            ref={copyButtonRef}
            label={copyLabel}
            size="lg"
            tooltip={isCopied ? t("copy.done") : copyLabel}
            aria-describedby={copyFailed ? statusId : undefined}
            icon={<Icon icon={isCopied ? "check" : "copy"} />}
            onClick={() => void handleCopy()}
          />
        </StackItem>
      </HStack>
    </Field>
  );
}
