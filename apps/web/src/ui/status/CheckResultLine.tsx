import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { CheckResultBadge, type CheckResult } from "./CheckResultBadge";

/** The finding starts beside its result and can use the whole next line on a phone. */
export function CheckResultLine({ result, children }: { result: CheckResult; children?: ReactNode }) {
  return (
    <Text className="oc-check-result-line">
      <CheckResultBadge result={result} />{" "}{children}
    </Text>
  );
}
