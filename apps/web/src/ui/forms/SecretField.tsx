import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { ComponentProps } from "react";
import { useTranslation } from "react-i18next";

type InputProps = ComponentProps<typeof TextInput>;

/** Stands for a saved secret. Always the same, so it says nothing about the value or its length. */
const SAVED_MASK = "••••••••••••";

/**
 * A field for a password, key, token or secret address. The server never sends a saved one back, so the field shows
 * that it is there: a fixed mask in the ink of an entered value, and one line saying that an empty field keeps it.
 */
export function SecretField({ isSaved = false, savedHint = SAVED_MASK, note, hint, isMultiline = false, type = "password", ...field }: {
  /** A saved secret stays when the field is left empty. False once it has to be entered again. */
  isSaved?: boolean;
  /** What the server says about the saved value without giving it away, such as a webhook's host. */
  savedHint?: string;
  /** Said under the label in place of the saved line, such as why the secret has to be entered again. */
  note?: string;
  /** What to enter: under the label of an empty field, behind the label's help button once one is saved. */
  hint?: string;
  /** A key file's text, over several lines. */
  isMultiline?: boolean;
  type?: "password" | "text";
} & Pick<InputProps, "label" | "value" | "labelTooltip" | "placeholder" | "isRequired" | "isOptional" | "isDisabled" | "status"> & {
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation("common");
  const shared = {
    ...field,
    // A saved secret is neither missing nor optional, so its label carries no marker.
    isRequired: !isSaved && field.isRequired === true ? true as const : undefined,
    isOptional: !isSaved && field.isOptional === true ? true as const : undefined,
    description: note ?? (isSaved ? t("field.savedSecret") : hint),
    labelTooltip: isSaved || note ? field.labelTooltip ?? hint : field.labelTooltip,
    placeholder: isSaved ? savedHint : field.placeholder,
    containerClassName: isSaved ? "oc-saved-secret" : undefined,
    "data-oc-secret": true,
  };
  return isMultiline
    ? <TextArea {...shared} />
    // A password manager would fill in the member's own password, which a save then stores over the secret.
    : <TextInput {...shared} type={type} autoComplete={type === "password" ? "new-password" : "off"} />;
}
