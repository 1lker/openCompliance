import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Popover } from "@astryxdesign/core/Popover";
import { Selector } from "@astryxdesign/core/Selector";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { useTranslation } from "react-i18next";
import { useIsNarrow } from "./breakpoints";
import type { ListDisplay } from "./listDisplay";
import "./displayOptions.css";

export type SortMenuOption<V extends string> = { value: V; label: string };

type DisplayOptions = {
  display: ListDisplay;
  groupLabel: string;
  pageOnly?: boolean;
  groupingUnavailable?: boolean;
  properties: Record<string, string>;
  onDisplayChange: (display: ListDisplay) => void;
};

/** One display trigger at the end of the filter bar. The register owns its search and paging. */
export function SortMenu<V extends string>({
  options, value, onChange, settings,
}: {
  options: readonly SortMenuOption<V>[];
  value: V;
  onChange: (value: V) => void;
  settings?: DisplayOptions;
}) {
  const { t } = useTranslation("controls-frameworks");
  const narrow = useIsNarrow();
  const current = options.find((option) => option.value === value)?.label ?? "";
  const label = t("displayOptions");
  const hidden = new Set(settings?.display.hidden?.split(","));
  const grouping = settings?.pageOnly ? t("groupPage") : t("grouping");
  return (
    <Popover
      label={label}
      alignment="end"
      placement="below"
      width={301}
      className="oc-display-panel"
      content={(
        <div className="oc-display-options">
          {settings && (
            <div>
              <span aria-hidden="true">{grouping}</span>
              <Selector
                label={grouping}
                isDisabled={settings.groupingUnavailable}
                isLabelHidden
                variant="ghost"
                options={[{ value: "none", label: t("noGrouping") }, { value: "group", label: settings.groupLabel }]}
                value={!settings.groupingUnavailable && settings.display.grouped ? "group" : "none"}
                onChange={(next) => settings.onDisplayChange({ hidden: settings.display.hidden, grouped: next === "group" })}
              />
            </div>
          )}
          <div>
            <span aria-hidden="true">{t("ordering")}</span>
            <Selector
              label={t("ordering")}
              isLabelHidden
              variant="ghost"
              options={[...options]}
              value={value}
              onChange={(next) => {
                const chosen = options.find((option) => option.value === next);
                if (chosen) onChange(chosen.value);
              }}
            />
          </div>
          {settings && (
            <div role="group" aria-label={t("displayProperties")}>
              <span aria-hidden="true">{t("displayProperties")}</span>
              {Object.entries(settings.properties).map(([key, name]) => (
                <ToggleButton
                  key={key}
                  label={name}
                  size="sm"
                  isPressed={!hidden.has(key)}
                  onPressedChange={(pressed) => {
                    const next = new Set(hidden);
                    if (pressed) next.delete(key);
                    else next.add(key);
                    settings.onDisplayChange({ grouped: settings.display.grouped, hidden: [...next].join(",") || undefined });
                  }}
                />
              ))}
            </div>
          )}
        </div>
      )}
    >
      <Button
        label={label}
        aria-label={t("displayOrder", { order: current })}
        variant="secondary"
        icon={<Icon icon="viewColumns" size="sm" />}
        isIconOnly={narrow}
        tooltip={narrow ? label : undefined}
      />
    </Popover>
  );
}
