import { Text } from "@astryxdesign/core/Text";
import { Token } from "@astryxdesign/core/Token";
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
import { isScopeFailure } from "../../program-scope/useScopeRecords";
import { sessionScopeKey } from "../../shared/access";
import { isRecord } from "../../shared/decoders";
import { SEARCH_DEBOUNCE_MS } from "../../shared/limits";
import { withRequestTimeout } from "../../shared/timeouts";
import { PageFailure } from "../states/PageFailure";
import { UnavailableOption, useUnavailableOptionGuard } from "./PersonPicker";

/** One server answer: the records that hold the text (the first ones with no text), and whether the server holds more. */
export type SearchAnswer<T> = { items: T[]; hasMore: boolean };

/** An option with a supporting line under its label, such as the control an evidence request belongs to. */
export function describedItem(id: string, label: string, description: string): SearchableItem {
  return { id, label, auxiliaryData: { description } };
}

function supportingLine({ auxiliaryData }: SearchableItem) {
  return isRecord(auxiliaryData) && typeof auxiliaryData.description === "string" ? auxiliaryData.description : undefined;
}

/** What the picker says about the records it offers. */
export type SearchPickerWords = {
  placeholder: string;
  /** The last read with no text found nothing: the list is empty. */
  emptyList: string;
  noMatch: string;
  /** Under a search whose answer is cut short. */
  moreMatch: string;
  /** Under the first records, before any text, when the server holds more: left out, nothing shows there. */
  moreOnOpen?: string;
  loadFailed: string;
};

type SharedProps<T> = {
  access: WorkspaceAccess;
  label: string;
  /** The section's title already shows the same words: the label is then read out only. */
  isLabelHidden?: boolean;
  /** Help for the field, behind the (i) after its label. */
  labelTooltip?: string;
  isDisabled?: boolean;
  isRequired?: boolean;
  isOptional?: boolean;
  status?: TypeaheadStatus;
  /** Asks the server: with blank text, for the first records. */
  search: (access: WorkspaceAccess, text: string, signal: AbortSignal) => Promise<SearchAnswer<T>>;
  /** The option a record shows: its ID and its label, with a supporting line when made by `describedItem`. */
  toItem: (record: T) => SearchableItem;
  words: SearchPickerWords;
  /** Why a record cannot be chosen, such as one already linked; the option shows the reason and stays unchosen. */
  unavailableReason?: (id: string) => string | undefined;
  /** A 401, 403, 404 or a reply from another scope: the caller hands the view to its own refusal. */
  onAccessError: (failure: unknown) => void;
};

export type SearchPickerProps<T> = SharedProps<T> & (
  | { isMultiple?: false; value: SearchableItem | null; onChange: (record: T | null) => void }
  | {
    isMultiple: true;
    value: readonly SearchableItem[];
    onChange: (items: SearchableItem[]) => void;
    /** A chosen record keeps the supporting line of its option, where two records may have one name. */
    hasLineInToken?: boolean;
  }
);

/** The menu shows every record a server answer holds; it never drops some of them unseen. */
const EVERY_RESULT = Number.POSITIVE_INFINITY;

/**
 * The picker for records the server searches (DESIGN.md pattern 9), built as the member picker is: it opens on the
 * first records and asks the server again as the person types, so every record can be found, however many there are.
 * One record, or several as removable tokens.
 */
export function SearchPicker<T>(props: SearchPickerProps<T>) {
  const { access, label, isLabelHidden = false, labelTooltip, isDisabled = false, isRequired = false, isOptional = false, words } = props;
  const [failed, setFailed] = useState(false);
  // The last read with no search found nothing, and no search since found anything: the list is empty.
  const [nobody, setNobody] = useState(false);
  // The server holds more records for the last search than one answer shows.
  const [hasMore, setHasMore] = useState(false);
  const returned = useRef(new Map<string, T>());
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

  const source = useMemo<SearchSource<SearchableItem>>(() => {
    const read = async (text: string): Promise<SearchableItem[]> => {
      reading.current?.abort();
      const own = new AbortController();
      reading.current = own;
      const search = text.trim();
      try {
        const answer = await latest.current.search(latest.current.access, text, withRequestTimeout(own.signal));
        if (own.signal.aborted) return [];
        setFailed(false);
        setHasMore(answer.hasMore);
        if (search === "" || answer.items.length > 0) setNobody(answer.items.length === 0);
        const items = answer.items.map((record) => {
          const item = latest.current.toItem(record);
          returned.current.set(item.id, record);
          return item;
        });
        return items;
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
    ? { type: "warning", message: words.emptyList }
    : props.status;
  const menu: BaseTypeaheadMenu = {
    role: "listbox",
    render: ({ listbox, isEmptySearch }) => {
      const more = !hasMore ? undefined : isEmptySearch ? words.moreOnOpen : words.moreMatch;
      return (
        <>
          {listbox}
          {more && (
            <VStack paddingInline={3} paddingBlock={2}>
              <Text as="p" type="supporting" color="secondary">{more}</Text>
            </VStack>
          )}
        </>
      );
    },
  };
  const shared = {
    ref: input,
    label,
    isLabelHidden,
    labelTooltip,
    placeholder: words.placeholder,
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
    emptySearchText: words.noMatch,
    menu,
    renderItem: (item: SearchableItem) => {
      const reason = unavailable(item.id);
      const option = (
        <TypeaheadItem item={item} isDisabled={reason !== undefined} className="oc-person-picker-option oc-record-option"
          description={reason ?? supportingLine(item)} />
      );
      return reason === undefined ? option : <UnavailableOption>{option}</UnavailableOption>;
    },
  } as const;

  // One block: a failure and its Retry stay under this field.
  return (
    <VStack gap={2} hAlign="stretch" width="100%">
      {props.isMultiple ? (
        <Tokenizer<SearchableItem>
          {...shared}
          handleRef={many}
          presentation="popover"
          renderToken={(item, onRemove) => (
            <Token className="oc-record-token" isDisabled={isDisabled} onRemove={isDisabled ? undefined : onRemove}
              label={props.isMultiple && props.hasLineInToken ? [item.label, supportingLine(item)].filter(Boolean).join(" · ") : item.label} />
          )}
          value={[...props.value]}
          onChange={(items) => {
            const chosen = items.filter(({ id }) => unavailable(id) === undefined);
            if (props.isMultiple) props.onChange(chosen);
          }}
        />
      ) : (
        <Typeahead<SearchableItem>
          {...shared}
          handleRef={one}
          value={props.value}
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
          title={words.loadFailed}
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
