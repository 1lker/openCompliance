import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, useRef, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { SavedChange } from "../../shared/savedChanges";
import { DateText } from "../DateText";
import { Facts, InlineFacts, InlineRow } from "../layout";
import { Person, type PersonRecord } from "../Person";
import { Notice } from "../states/Notice";

/** A long value is cut after this many lines, unless the field asks to show it whole. */
const VALUE_LINES = 3;

export type SavedChangesNoticeProps = {
  /** The fields that changed in the record since the form opened; a new list moves focus to the notice. */
  changes: readonly SavedChange[];
  /** Who saved the record last and, where the record says so for the same change, when. */
  lastChange?: { by: PersonRecord; at?: string };
  /** Replaces the sentence that says every entry was kept, for a form that had to clear one, such as a typed key. */
  description?: string;
};

/**
 * Shown at the top of a form whose save was refused because the record changed since the form opened. The form keeps
 * what the person entered; this names each field that changed and its saved value, and for a field they changed too,
 * both values. It takes focus as `FormErrorSummary` does, since the save button can be a screen away. The form clears
 * it on the next save.
 */
export function SavedChangesNotice({ changes, lastChange, description }: SavedChangesNoticeProps) {
  const { t } = useTranslation("shell-home");
  const titleId = useId();
  const region = useRef<HTMLDivElement>(null);
  useEffect(() => {
    region.current?.scrollIntoView({ block: "nearest" });
    // A notice taller than the form's view is read from its title.
    region.current?.querySelector(`#${CSS.escape(titleId)}`)?.scrollIntoView({ block: "nearest" });
    region.current?.focus({ preventScroll: true });
  }, [changes, titleId]);

  const alsoYours = changes.filter((change) => change.yours !== undefined);
  const updated = changes.filter((change) => change.yours === undefined);
  const value = (content: ReactNode, isWhole?: boolean) => <Text maxLines={isWhole ? undefined : VALUE_LINES}>{content}</Text>;
  const labelled = (label: string, content: ReactNode, isWhole?: boolean) => (
    <VStack gap={0.5}>
      <Text type="supporting" color="secondary">{label}</Text>
      {value(content, isWhole)}
    </VStack>
  );

  return (
    <div ref={region} tabIndex={-1} role="region" aria-labelledby={titleId}>
      <Notice
        status="error"
        announcement="none"
        title={<span id={titleId}>{t("savedChanges.title")}</span>}
        description={description ?? t(alsoYours.length > 0 ? "savedChanges.replaces" : "savedChanges.keepBoth")}
      >
        <VStack gap={4}>
          {lastChange && (
            <InlineFacts
              items={[
                <InlineRow key="by" as="span">
                  <Text type="supporting" color="secondary">{t("savedChanges.lastChangedBy")}</Text>
                  <Person person={lastChange.by} inline />
                </InlineRow>,
                ...(lastChange.at ? [<DateText key="at" value={lastChange.at} withTime />] : []),
              ]}
            />
          )}
          {alsoYours.length > 0 && (
            <VStack gap={2}>
              <Text weight="medium">{t("savedChanges.alsoYours")}</Text>
              <Facts
                placement="stack"
                items={alsoYours.map((change) => ({
                  label: change.label,
                  value: (
                    <VStack gap={2}>
                      {labelled(t("savedChanges.savedValue"), change.saved, change.isWhole)}
                      {labelled(t("savedChanges.yourValue"), change.yours ?? t("savedChanges.inField"), change.isWhole)}
                    </VStack>
                  ),
                }))}
              />
            </VStack>
          )}
          {updated.length > 0 && (
            <VStack gap={2}>
              <Text weight="medium">{t("savedChanges.updated")}</Text>
              <Facts placement="stack" items={updated.map((change) => ({ label: change.label, value: value(change.saved, change.isWhole) }))} />
            </VStack>
          )}
        </VStack>
      </Notice>
    </div>
  );
}
