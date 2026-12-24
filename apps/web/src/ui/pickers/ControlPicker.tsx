import { useCallback } from "react";
import { translate } from "../../i18n/controlsFrameworks";
import type { SearchableItem, TypeaheadStatus } from "@astryxdesign/core/Typeahead";
import type { WorkspaceAccess } from "../../api";
import { searchControls } from "../../controls/controlSearch";
import type { Control } from "../../controls/transport";
import { SearchPicker, type SearchAnswer, type SearchPickerWords } from "./SearchPicker";

/** A control the field names: its ID and its title. */
export type NamedControl = Pick<Control, "id" | "title">;

type SharedProps = {
  access: WorkspaceAccess;
  label: string;
  /** The section's title already shows the same words: the label is then read out only. */
  isLabelHidden?: boolean;
  isDisabled?: boolean;
  isRequired?: boolean;
  isOptional?: boolean;
  status?: TypeaheadStatus;
  /** Offers only the controls this member owns. */
  ownerId?: string;
  /** Why a control cannot be chosen, such as one already linked; the option shows the reason and stays unchosen. */
  unavailableReason?: (controlId: string) => string | undefined;
  /** A 401, 403, 404 or a reply from another scope: the caller hands the view to its own refusal. */
  onAccessError: (failure: unknown) => void;
};

export type ControlPickerProps = SharedProps & (
  | { isMultiple?: false; value: NamedControl | null; onChange: (control: Control | null) => void }
  | { isMultiple: true; value: readonly NamedControl[]; onChange: (controls: NamedControl[]) => void }
);

/** A control as an option of the search picker. */
export const controlItem = ({ id, title }: NamedControl): SearchableItem => ({ id, label: title });

/** What every field that searches the register says. */
export const controlSearchWords: SearchPickerWords = {
  get placeholder() { return translate("searchControls"); },
  get emptyList() { return translate("noControlsYetCreateAControlInControls"); },
  get noMatch() { return translate("noControlsMatchThisSearch"); },
  get moreMatch() { return translate("moreControlsMatchTypeMoreOfTheTitle"); },
  get loadFailed() { return translate("couldNotLoadControlsText"); },
};

/**
 * The one control picker (DESIGN.md pattern 9), the shared search picker over the register: it opens on the newest
 * controls and asks the server again as the person types, so every control in the register can be found by its title,
 * objective or scope.
 */
export function ControlPicker(props: ControlPickerProps) {
  const { ownerId } = props;
  const search = useCallback(async (access: WorkspaceAccess, text: string, signal: AbortSignal): Promise<SearchAnswer<Control>> => {
    const { controls, hasMore } = await searchControls(access, text, signal, ownerId);
    return { items: controls, hasMore };
  }, [ownerId]);
  const shared = {
    access: props.access,
    label: props.label,
    isLabelHidden: props.isLabelHidden,
    isDisabled: props.isDisabled,
    isRequired: props.isRequired,
    isOptional: props.isOptional,
    status: props.status,
    unavailableReason: props.unavailableReason,
    onAccessError: props.onAccessError,
    search,
    toItem: controlItem,
    words: controlSearchWords,
  };
  if (props.isMultiple) {
    const onChange = props.onChange;
    return (
      <SearchPicker<Control> {...shared} isMultiple value={props.value.map(controlItem)}
        onChange={(items) => onChange(items.map(({ id, label }) => ({ id, title: label })))} />
    );
  }
  return (
    <SearchPicker<Control> {...shared} value={props.value ? controlItem(props.value) : null} onChange={props.onChange} />
  );
}
