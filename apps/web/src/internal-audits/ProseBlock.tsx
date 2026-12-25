import type { ReactNode } from "react";
import { Text } from "@astryxdesign/core/Text";
import { TightStack } from "../ui/layout";

/** A quiet label over the written text or records it names, on an audit's and a nonconformity's record. */
export function ProseBlock({ label, children }: { label: string; children: ReactNode }) {
  return (
    <TightStack>
      <Text type="label" color="secondary">{label}</Text>
      {children}
    </TightStack>
  );
}
