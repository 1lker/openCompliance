import { useTranslation } from "react-i18next";
import type { ReactNode } from "react";
import { providerDisplay } from "../connectors/providerDisplay";
import { ContentStack, DividerRows, RowSection, RowSections } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import { Mark } from "../ui/marks/Mark";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { coverageHref, type connectionStatus } from "./display";
import type { CoverageConnector } from "./transport";

type Provider = CoverageConnector["provider"];

/**
 * Tests listed once per connection: its name, how many tests it has here and its health stand on one row, and pressing
 * the row shows the tests. Connections keep the order in which their first test comes.
 */
export function ConnectionTests<Item>({ items, providerOf, connectionOf, isSettingsMissing, children }: {
  items: Item[];
  providerOf: (item: Item) => Provider;
  /** The connection's health, or nothing while it has not been read. */
  connectionOf: (item: Item) => ReturnType<typeof connectionStatus> | undefined;
  isSettingsMissing?: (item: Item) => boolean;
  /** One test, inside its connection's row; give it a key. */
  children: (item: Item) => ReactNode;
}) {
  const { t } = useTranslation("controls-frameworks");
  const byProvider = new Map<Provider, Item[]>();
  for (const item of items) {
    const provider = providerOf(item);
    byProvider.set(provider, [...(byProvider.get(provider) ?? []), item]);
  }
  return (
    <RowSections>
      {[...byProvider].map(([provider, tests]) => {
        const first = tests[0]!;
        const connection = connectionOf(first);
        return (
          <RowSection
            key={provider}
            label={<Mark kind="connector" id={provider}>{providerDisplay[provider].label}</Mark>}
            count={tests.length}
            defaultIsOpen={false}
            meta={connection && (
              <ConnectorHealthText state={connection.health} reason={connection.detail}
                settingsMissing={isSettingsMissing?.(first)} size="supporting" />
            )}
          >
            <ContentStack>
              <DividerRows kind="log">{tests.map(children)}</DividerRows>
              <TextLink href={coverageHref(provider)}>{t("viewInConnectorCoverage")}</TextLink>
            </ContentStack>
          </RowSection>
        );
      })}
    </RowSections>
  );
}
