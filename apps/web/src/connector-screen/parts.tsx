import { translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";
import { testRecordHref } from "../test-catalog/route";
import { formatNumber } from "../i18n";
import { Facts, InlineRow, MachineText, Region, StatTile, TileGrid } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { useRunNotice } from "./runNotice";

export function daysText(days: number | null | undefined): string {
  if (days === null || days === undefined) return translate("connections.notSet");
  return translate("connections.days", { count: days, number: formatNumber(days) });
}

export function listText(values: readonly string[] | null | undefined, none = translate("connections.none")): string {
  if (values === null || values === undefined) return translate("connections.notSet");
  return values.length === 0 ? none : values.join(", ");
}

export type RunFigure = {
  label: string;
  value: number;
  /** The whole the value is a part of; the tile then reads `41 of 44`. */
  of?: number;
  unit?: string;
  /** Draws the part of the whole as a bar: only for the share that is in order, where a full bar is the good answer. */
  bar?: boolean;
  /** Shown at zero too. Every other figure counts what needs someone and is left out at zero. */
  always?: boolean;
};

/** The figures of the latest run, as stat tiles (DESIGN.md "Stat tiles": one figure each, no `0 …` facts). */
export function RunFigures({ label, figures }: { label: string; figures: readonly RunFigure[] }) {
  const { t } = useTranslation("workspace-admin");
  const shown = figures.filter((figure) => figure.always || figure.value > 0);
  if (shown.length === 0) return null;
  return (
    <TileGrid aria-label={label} maxColumns={shown.length > 3 ? 4 : 3} isBesidePanel>
      {shown.map((figure) => {
        const unit = figure.of !== undefined
          ? t(figure.unit ? "connections.ofUnit" : "connections.ofTotal", { total: formatNumber(figure.of), unit: figure.unit })
          : figure.unit;
        return (
          <StatTile
            key={figure.label}
            label={figure.label}
            value={formatNumber(figure.value)}
            unit={unit}
            progress={figure.bar && figure.of !== undefined
              ? { label: figure.label, value: figure.value, max: Math.max(figure.of, 1) }
              : undefined}
          />
        );
      })}
    </TileGrid>
  );
}

/** A device, host or account in a result table: its name, then the identifier people match it by, on one line. */
export function NamedCell({ name, id }: { name: string; id?: string | null }) {
  return (
    <InlineRow>
      <Text weight="semibold">{name}</Text>
      {id && id !== name && <MachineText type="supporting" color="secondary">{id}</MachineText>}
    </InlineRow>
  );
}

export function Quiet({ children }: { children: ReactNode }) {
  return <Text color="secondary">{children}</Text>;
}

/**
 * One region of what the latest run read: the test's settings as facts, then the run's figures and rows, or one muted
 * line while there is no run to show. `Test settings` opens the test's Settings tab, where the parameters are set.
 */
export function RunRegion({ provider, title, ruleId, parameters, hasRun, disconnected, unsetNamed = false, hasSettings = true, suggestion, children }: {
  provider: ConnectorProvider;
  title: string;
  /** The test whose settings the parameters belong to. */
  ruleId: string;
  /** `isUnset` marks a required setting the run reported as not set. */
  parameters: readonly { label: string; value: string; isUnset?: boolean }[];
  hasRun: boolean;
  disconnected: boolean;
  /** The run reported this region's unset settings, so the page's notice or the test row names them: not again here. */
  unsetNamed?: boolean;
  /** False when the test has no settings at all, so `Test settings` would open a tab the test does not have. */
  hasSettings?: boolean;
  /** A one-press way to set a setting the run needs, shown before `Test settings`. */
  suggestion?: ReactNode;
  children?: ReactNode;
}) {
  const { t } = useTranslation("workspace-admin");
  const { running } = useRunNotice();
  const label = providerDisplay[provider].label;
  const setParameters = unsetNamed ? parameters.filter((item) => !item.isUnset) : parameters;
  return (
    <Region
      title={title}
      actions={(
        <>
          {suggestion}
          {hasSettings && <ActionLink href={testRecordHref(ruleId, "settings")} label={t("connections.testSettings")} />}
        </>
      )}
    >
      {hasRun ? children : running ? null : (
        <Quiet>
          {disconnected
            ? t("connections.reconnectRun", { label })
            : t("connections.startRun", { label })}
        </Quiet>
      )}
      {setParameters.length > 0 && (
        <Facts placement="page" aria-label={t("connections.properties", { title })}>
          {setParameters.map((item) => (
            <MetadataListItem key={item.label} label={item.label}>{item.value}</MetadataListItem>
          ))}
        </Facts>
      )}
    </Region>
  );
}
