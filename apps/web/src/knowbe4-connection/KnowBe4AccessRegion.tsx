import { connectorCount } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { Knowbe4Scope } from "./transport";

/**
 * The KnowBe4 Reporting API read-only GET endpoints and their latest grant states.
 */
export default function KnowBe4AccessRegion({
  scopes,
  description,
}: {
  scopes: readonly Knowbe4Scope[];
  description: string;
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();

  return (
    <Region
      title={t("providers.common.access")}
      meta={scopes.length > 0 ? (t("providers.knowbe4.endpoints", { count: scopes.length, amount: connectorCount(scopes.length) })) : undefined}
      description={description}
    >
      {scopes.length > 0 && (
        <Rows aria-label={t("providers.knowbe4.knowbe4ReportingAPIEndpoints")}>
          {scopes.map((item) => {
            const status = (
              <LifecycleText
                kind="connector_scope"
                state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
              />
            );
            return (
              <ListItem
                key={item.scope}
                label={<MachineText><BreakAtSeparators value={item.scope} /></MachineText>}
                description={(
                  <TightStack>
                    <Text color="secondary">{item.purpose}</Text>
                    {narrow && status}
                  </TightStack>
                )}
                endContent={narrow ? undefined : status}
              />
            );
          })}
        </Rows>
      )}
    </Region>
  );
}
