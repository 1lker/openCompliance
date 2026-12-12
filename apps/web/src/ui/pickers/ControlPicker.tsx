import { Text } from "@astryxdesign/core/Text";
import { Tokenizer, type TokenizerHandle } from "@astryxdesign/core/Tokenizer";
import {
  Typeahead,
  TypeaheadItem,
  type BaseTypeaheadHandle,
  type BaseTypeaheadMenu,
  type SearchableItem,
  type SearchSource,
  type TypeaheadStatus,
} from "@astryxdesign/core/Typeahead";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../../api";
import { searchControls } from "../../controls/controlSearch";
import type { Control } from "../../controls/transport";
import { isScopeFailure } from "../../program-scope/useScopeRecords";
import { sessionScopeKey } from "../../shared/access";
import { SEARCH_DEBOUNCE_MS } from "../../shared/limits";
import { withRequestTimeout } from "../../shared/timeouts";
import { PageFailure } from "../states/PageFailure";
import { UnavailableOption, useUnavailableOptionGuard } from "./PersonPicker";

/** A control the field names: its ID and its title. */
export type NamedControl = Pick<Control, "id" | "title">;

type ControlItem = SearchableItem;

type SharedProps = {
  access: WorkspaceAccess;
  label: string;
  isDisabled?: boolean;
  isRequired?: boolean;
  isOptional?: boolean;
  status?: TypeaheadStatus;
  /** Why a control cannot be chosen, such as one already linked; the option shows the reason and stays unchosen. */
  unavailableReason?: (controlId: string) => string | undefined;
  /** A 401, 403, 404 or a reply from another scope: the caller hands the view to its own refusal. */
  onAccessError: (failure: unknown) => void;
};

export type ControlPickerProps = SharedProps & (
  | { isMultiple?: false; value: NamedControl | null; onChange: (control: Control | null) => void }
  | { isMultiple: true; value: readonly NamedControl[]; onChange: (controls: NamedControl[]) => void }
);

/** The menu shows every control a server answer holds; it never drops some of them unseen. */
const EVERY_RESULT = Number.POSITIVE_INFINITY;

const toItem = ({ id, title }: NamedControl): ControlItem => ({ id, label: title });

/**
 * The one control picker (DESIGN.md pattern 9), built as the member picker is: it opens on the newest controls and
 * asks the server again as the person types, so every control in the register can be found by its title, objective
 * or scope.
 */
export function ControlPicker(props: ControlPickerProps) {
  const { access, label, isDisabled = false, isRequired = false, isOptional = false } = props;
  const [failed, setFailed] = useState(false);
  // The last read with no search found no control, and no search since found one: the register is empty.
  const [nobody, setNobody] = useState(false);
  // The server holds more controls for the last search than one answer shows.
  const [hasMore, setHasMore] = useState(false);
  const returned = useRef(new Map<string, Control>());
  const reading = useRef<AbortController | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const one = useRef<BaseTypeaheadHandle>(null);
  const many = useRef<TokenizerHandle>(null);
  const latest = useRef(props);
  latest.current = props;
  const scopeKey = JSON.stringify(sessionScopeKey(access));

  // A read runs on when the list closes, so an answer from another scope still reaches the caller; leaving the
  // scope or the screen stops it, and a new scope forgets what the last one said.
  useEffect(() => () => {
    reading.current?.abort();
    setFailed(false);
    setNobody(false);
    setHasMore(false);
  }, [scopeKey]);
  useUnavailableOptionGuard(input);

  const source = useMemo<SearchSource<ControlItem>>(() => {
    const read = async (text: string): Promise<ControlItem[]> => {
      reading.current?.abort();
      const own = new AbortController();
      reading.current = own;
      const search = text.trim();
      try {
        const answer = await searchControls(latest.current.access, text, withRequestTimeout(own.signal));
        if (own.signal.aborted) return [];
        setFailed(false);
        setHasMore(answer.hasMore);
        if (search === "" || answer.controls.length > 0) setNobody(answer.controls.length === 0);
        for (const control of answer.controls) returned.current.set(control.id, control);
        return answer.controls.map(toItem);
      } catch (failure: unknown) {
        if (own.signal.aborted) return [];
        if (isScopeFailure(failure)) {
          latest.current.onAccessError(failure);
          return [];
        }
        setFailed(true);
        // A failed focus load arrives empty, which closes the list; the next focus or Retry loads it again.
        if (text === "") return [];
        // A failed search leaves the list closed: the failure under the field is the one place that says so and
        // offers Retry. Rejecting keeps no empty answer for the text, so Retry asks the server again.
        one.current?.close();
        many.current?.close();
        throw failure;
      }
    };
    return { search: (text) => read(text), bootstrap: () => read("") };
  }, [scopeKey]);

  const unavailable = (id: string) => latest.current.unavailableReason?.(id);
  const status: TypeaheadStatus | undefined = nobody && !failed
    ? { type: "warning", message: "No controls yet. Create a control in Controls first." }
    : props.status;
  const menu: BaseTypeaheadMenu = {
    role: "listbox",
    render: ({ listbox, isEmptySearch }) => (
      <>
        {listbox}
        {hasMore && !isEmptySearch && (
          <VStack paddingInline={3} paddingBlock={2}>
            <Text as="p" type="supporting" color="secondary">
              More controls match. Type more of the title to narrow the list.
            </Text>
          </VStack>
        )}
      </>
    ),
  };
  const shared = {
    ref: input,
    label,
    placeholder: "Search controls",
    searchSource: source,
    hasEntriesOnFocus: true,
    maxMenuItems: EVERY_RESULT,
    debounceMs: SEARCH_DEBOUNCE_MS,
    isRequired,
    isOptional,
    isDisabled,
    width: "100%",
    startIcon: "search",
    status,
    emptySearchText: "No controls match this search.",
    menu,
    renderItem: (item: ControlItem) => {
      const reason = unavailable(item.id);
      const option = (
        <TypeaheadItem item={item} isDisabled={reason !== undefined} className="oc-person-picker-option" description={reason} />
      );
      return reason === undefined ? option : <UnavailableOption>{option}</UnavailableOption>;
    },
  } as const;

  // One block: a failure and its Retry stay under this field.
  return (
    <VStack gap={2} hAlign="stretch" width="100%">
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
            input.current?.focus();
            one.current?.open();
            many.current?.open();
          }}
        />
      )}
    </VStack>
  );
}
