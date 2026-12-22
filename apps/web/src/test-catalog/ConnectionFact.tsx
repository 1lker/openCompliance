import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { Trans } from "react-i18next";
import type { ConnectorHealth } from "../api";
import { DateText } from "../ui/DateText";
import { TightStack } from "../ui/layout";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";

/** A test's connection to its source and, once disconnected, since when: every result shown is from before then. */
export function ConnectionFact({ state, since, action }: {
  state: ConnectorHealth;
  since?: string | null;
  action?: ReactNode;
}) {
  return (
    <TightStack>
      <ConnectorHealthText state={state} />
      {since && (
        <Text type="supporting" color="secondary">
          <Trans ns="security-operations" i18nKey="tests.disconnectedSince" components={{ date: <DateText value={since} withTime /> }} />
        </Text>
      )}
      {action}
    </TightStack>
  );
}
