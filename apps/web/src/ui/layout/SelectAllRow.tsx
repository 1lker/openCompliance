import { translate } from "../../i18n/controlsFrameworks";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { GUTTER_SELECTION_QUERY, useMediaQuery } from "../breakpoints";
import type { SelectAllState } from "./useBulkSelection";
import "../ui.css";

/**
 * The one select-all of a list drawn as several `RegisterTable`s, one for each `RowSection`, each with
 * `hasSelectAll={false}`. It sits above the groups, where a single table's header row would: the label starts on the
 * titles' line, and on a wide screen with a fine pointer the checkbox hangs in the gutter as the rows' checkboxes do.
 * It selects the rows the open groups show (`useBulkSelection`'s `rows`). On a wide screen with a fine pointer it stays
 * out of sight (still in the tab order, and shown while focused) until a row is selected, as the rows' checkboxes do.
 */
export function SelectAllRow({ selectAll }: { selectAll: SelectAllState }) {
  const gutterSelection = useMediaQuery(GUTTER_SELECTION_QUERY);
  return (
    <div
      className="oc-select-all-row"
      data-oc-gutter-selection={gutterSelection ? "true" : undefined}
      data-oc-has-selection={selectAll.value === false ? undefined : "true"}
    >
      <div className="oc-selection-cell">
        <CheckboxInput
          label={translate("allRows")}
          isLabelHidden
          value={selectAll.value}
          isDisabled={selectAll.isDisabled}
          onChange={selectAll.toggle}
          size="sm"
        />
      </div>
      <span
        className="oc-select-all-label"
        aria-hidden="true"
        onClick={selectAll.isDisabled ? undefined : selectAll.toggle}
      >
        {translate("selectAll")}
      </span>
    </div>
  );
}
