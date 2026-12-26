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
export function newerResultFact(result: CheckResult | null, newer: Pick<components["schemas"]["NewerResult"], "result" | "checkedAt"> | null | undefined) {
  if (!newer || newer.result === result) return null;
  return (
    <InlineRow key={newer.checkedAt}>
      <Text as="span" type="supporting" color="secondary">
        <Trans ns="controls-frameworks" i18nKey="newerResult" components={{ date: <DateText value={newer.checkedAt} withTime /> }} />
      </Text>
      <CheckResultText result={newer.result} size="supporting" />
    </InlineRow>
  );
}
