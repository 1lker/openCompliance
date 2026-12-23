import { Text } from "@astryxdesign/core/Text";
import { Trans } from "react-i18next";
import type { components } from "../generated/schema";
import { DateText } from "../ui/DateText";
import { InlineRow } from "../ui/layout";
import { CheckResultText, type CheckResult } from "../ui/status/CheckResultBadge";

/**
 * The later result of the same test on the same target, where it reads differently from the one shown: a linked check
 * keeps the result it was linked with. Null when there is none or it says the same.
 */
export function newerResultFact(result: CheckResult, newer: components["schemas"]["NewerResult"] | null | undefined) {
  if (!newer || newer.result === result) return null;
  return (
    <InlineRow key="newer">
      <Text as="span" type="supporting" color="secondary">
        <Trans ns="controls-frameworks" i18nKey="newerResult" components={{ date: <DateText value={newer.checkedAt} withTime /> }} />
      </Text>
      <CheckResultText result={newer.result} size="supporting" />
    </InlineRow>
  );
}

/**
 * The later failure that counts in place of a linked pass, as the server counts it; null while the linked result
 * counts itself.
 */
export function replacingFailure(result: CheckResult, newer: components["schemas"]["NewerResult"] | null | undefined) {
  return result === "passed" && newer?.result === "failed" ? newer : null;
}
