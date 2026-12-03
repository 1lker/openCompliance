import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { policyStateLabel, type PolicyState } from "./transport";

const stateIcons: Record<PolicyState, IconName> = {
  draft: "copy", in_review: "search", changes_requested: "wrench", approved: "check",
  in_force: "checkDouble", superseded: "chevronsRight", retired: "stop",
};

export default function PolicyStatus({ state, revision }: { state: PolicyState; revision?: number }) {
  return (
    <HStack as="span" gap={1} vAlign="center" wrap="wrap">
      <Icon icon={stateIcons[state]} size="xsm" color="inherit" />
      <Text type="supporting">{policyStateLabel(state)}{revision === undefined ? "" : ` · revision ${revision}`}</Text>
    </HStack>
  );
}

const dateFormatter = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

export function PolicyDate({ value, missing }: { value: string | null; missing: string }) {
  return value === null ? missing : <time dateTime={value}>{dateFormatter.format(new Date(`${value}T00:00:00Z`))}</time>;
}
