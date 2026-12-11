import { Tokenizer, type TokenizerHandle } from "@astryxdesign/core/Tokenizer";
import {
  Typeahead,
  TypeaheadItem,
  type BaseTypeaheadHandle,
  type SearchableItem,
  type SearchSource,
} from "@astryxdesign/core/Typeahead";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sessionScopeKey } from "../shared/access";
import { SEARCH_DEBOUNCE_MS } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { PageFailure } from "../ui/layout";
import { searchControls } from "./controlSearch";
import type { Control } from "./transport";

/** A control the field names: its ID and its title. */
export type NamedControl = Pick<Control, "id" | "title">;

type ControlItem = SearchableItem;

type SharedProps = {
  access: WorkspaceAccess;
  label: string;
  isDisabled?: boolean;
  isRequired?: boolean;
  /** Why a control cannot be chosen, such as one already linked; the option shows the reason and stays unchosen. */
  unavailableReason?: (controlId: string) => string | undefined;
  /** A 401, 403, 404 or a reply from another scope: the caller hands the view to its own refusal. */
  onAccessError: (failure: unknown) => void;
};

export type ControlSearchPickerProps = SharedProps & (
  | { isMultiple?: false; value: Control | null; onChange: (control: Control | null) => void }
  | { isMultiple: true; value: readonly NamedControl[]; onChange: (controls: NamedControl[]) => void }
);

/** The menu shows every control a server answer holds; it never drops some of them unseen. */
const EVERY_RESULT = Number.POSITIVE_INFINITY;

const toItem = ({ id, title }: NamedControl): ControlItem => ({ id, label: title });

/**
 * The one control picker (DESIGN.md pattern 9): it opens on the newest controls and asks the server again as the
 * person types, so every control in the register can be found by its title, objective or scope.
 */
export default function ControlSearchPicker(props: ControlSearchPickerProps) {
  const { access, label, isDisabled = false, isRequired = false } = props;
  const [failed, setFailed] = useState(false);
  const [query, setQuery] = useState("");
  const returned = useRef(new Map<string, Control>());
  const reading = useRef<AbortController | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const one = useRef<BaseTypeaheadHandle>(null);
  const many = useRef<TokenizerHandle>(null);
  const latest = useRef(props);
  latest.current = props;
  const scopeKey = JSON.stringify(sessionScopeKey(access));

  // A read runs on when the list closes, so an answer from another scope still reaches the caller; leaving the
  // scope or the screen stops it.
  useEffect(() => () => reading.current?.abort(), [scopeKey]);
  const source = useMemo<SearchSource<ControlItem>>(() => {
    const read = async (text: string): Promise<ControlItem[]> => {
      reading.current?.abort();
      const own = new AbortController();
      reading.current = own;
      try {
        const controls = await searchControls(latest.current.access, text, withRequestTimeout(own.signal));
        if (own.signal.aborted) return [];
        setFailed(false);
        for (const control of controls) returned.current.set(control.id, control);
        return controls.map(toItem);
      } catch (failure: unknown) {
        if (own.signal.aborted) return [];
        if (isScopeFailure(failure)) {
          latest.current.onAccessError(failure);
          return [];
        }
        // The failure under the field is the one place that says so and offers Retry; an empty list would open over it.
        setFailed(true);
        one.current?.close();
        many.current?.close();
        return [];
      }
    };
    return { search: (text) => read(text), bootstrap: () => read("") };
  }, [scopeKey]);

  const unavailable = (id: string) => latest.current.unavailableReason?.(id);
  const shared = {
    ref: input,
    label,
    placeholder: "Search controls",
    searchSource: source,
    hasEntriesOnFocus: true,
    maxMenuItems: EVERY_RESULT,
    debounceMs: SEARCH_DEBOUNCE_MS,
    isRequired,
    isDisabled,
    startIcon: "search",
    onChangeQuery: setQuery,
    emptySearchText: query.trim() === "" ? "No controls yet. Create a control in Controls first." : "No controls match this search.",
    renderItem: (item: ControlItem) => {
      const reason = unavailable(item.id);
      return <TypeaheadItem item={item} isDisabled={reason !== undefined} description={reason} />;
    },
  } as const;

  return (
    <>
      {props.isMultiple ? (
        <Tokenizer<ControlItem>
          {...shared}
          handleRef={many}
          presentation="popover"
          value={props.value.map(toItem)}
          onChange={(items) => {
            const chosen = items.filter(({ id }) => unavailable(id) === undefined);
            if (props.isMultiple) props.onChange(chosen.map(({ id, label: title }) => ({ id, title })));
          }}
        />
      ) : (
        <Typeahead<ControlItem>
          {...shared}
          handleRef={one}
          value={props.value ? toItem(props.value) : null}
          onChange={(item) => {
            if (props.isMultiple) return;
            if (item && unavailable(item.id) !== undefined) return;
            props.onChange(item ? returned.current.get(item.id) ?? null : null);
          }}
        />
      )}
      {failed && (
        <PageFailure
          kind="load"
          title="Could not load controls."
          onRetry={() => {
            setFailed(false);
            input.current?.focus();
            one.current?.open();
            many.current?.open();
          }}
        />
      )}
    </>
  );
}
