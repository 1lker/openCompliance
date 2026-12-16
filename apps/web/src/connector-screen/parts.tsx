import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";
import { testRecordHref } from "../test-catalog/route";
import { formatCount } from "../ui/format";
import { Facts, MachineText, Region, StatTile, TightStack, TileGrid } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";

export function daysText(days: number | null | undefined): string {
  if (days === null || days === undefined) return "Not set";
  return days === 1 ? "1 day" : `${formatCount(days)} days`;
}

export function listText(values: readonly string[] | null | undefined, none = "None"): string {
  if (values === null || values === undefined) return "Not set";
  return values.length === 0 ? none : values.join(", ");
}

export function plural(count: number, singular: string, pluralForm: string): string {
  return `${formatCount(count)} ${count === 1 ? singular : pluralForm}`;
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
  const shown = figures.filter((figure) => figure.always || figure.value > 0);
  if (shown.length === 0) return null;
  return (
    <TileGrid aria-label={label} maxColumns={shown.length > 3 ? 4 : 3} isBesidePanel>
      {shown.map((figure) => {
        const unit = figure.of !== undefined
          ? `of ${formatCount(figure.of)}${figure.unit ? ` ${figure.unit}` : ""}`
          : figure.unit;
        return (
          <StatTile
            key={figure.label}
            label={figure.label}
            value={formatCount(figure.value)}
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

/** A device, host or account in a result table: its name, with the identifier people match it by under it. */
export function NamedCell({ name, id }: { name: string; id?: string | null }) {
  return (
    <TightStack>
      <Text weight="semibold">{name}</Text>
      {id && id !== name && <MachineText type="supporting" color="secondary">{id}</MachineText>}
    </TightStack>
  );
}

export function Quiet({ children }: { children: ReactNode }) {
  return <Text color="secondary">{children}</Text>;
}

/**
 * One region of what the latest run read: the test's settings as facts, then the run's figures and rows, or one muted
 * line while there is no run to show. `Test settings` opens the test's Settings tab, where the parameters are set.
 */
export function RunRegion({ provider, title, ruleId, parameters, hasRun, disconnected, children }: {
  provider: ConnectorProvider;
  title: string;
  /** The test whose settings the parameters belong to. */
  ruleId: string;
  parameters: readonly { label: string; value: string }[];
  hasRun: boolean;
  disconnected: boolean;
  children?: ReactNode;
}) {
  const label = providerDisplay[provider].label;
  return (
    <Region title={title} actions={<ActionLink href={testRecordHref(ruleId, "settings")} label="Test settings" />}>
      {hasRun ? children : (
        <Quiet>
          {disconnected
            ? `No completed run yet. Reconnect ${label} to read it.`
            : `No completed run yet. Choose Run now to read ${label}.`}
        </Quiet>
      )}
      {parameters.length > 0 && (
        <Facts placement="page" aria-label={`${title} settings`}>
          {parameters.map((item) => (
            <MetadataListItem key={item.label} label={item.label}>{item.value}</MetadataListItem>
          ))}
        </Facts>
      )}
    </Region>
  );
}
