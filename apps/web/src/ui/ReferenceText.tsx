import type { ComponentProps, ReactNode } from "react";
import { webAddressHref } from "../shared/webAddress";
import { BreakAtSeparators } from "./BreakAtSeparators";
import { MachineText } from "./layout/TextHelpers";
import { TextLink } from "./layout/TextLink";

type ReferenceTextProps = Pick<ComponentProps<typeof MachineText>, "type" | "color"> & {
  /** What a person typed to say where the evidence is: a web address, a path or a document number. */
  value: string | null | undefined;
  /** How a value that is not a web address reads, when not as machine text. */
  plain?: ReactNode;
};

/**
 * Where a piece of evidence is, as it was typed. A web address is a link that opens in a new tab, with the whole
 * address readable; everything else is text. Nothing is fetched from the address. In a narrow `Facts` strip a value
 * that would wrap takes the whole row (`oc-reference-text`).
 */
export function ReferenceText({ value, plain, type, color }: ReferenceTextProps) {
  if (!value) return plain ?? null;
  const href = webAddressHref(value);
  const text = <bdi className="oc-reference-text"><BreakAtSeparators value={value} /></bdi>;
  if (href) {
    return <TextLink href={href} target="_blank" rel="noopener noreferrer" type={type}>{text}</TextLink>;
  }
  return plain ?? <MachineText as="span" type={type} color={color}>{text}</MachineText>;
}
