import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { riskRegisterKeys } from "../risk-register/queries";
import { riskScoresOf } from "../risk-register/transport";
import { ChoiceGrid } from "../ui/forms/ReviewFields";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ContentStack, EmptyState, InlineFacts, InlineRow, PageFailure, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { starterRiskKeys, starterRisksQuery } from "./queries";
import { adoptStarterRisks, type OfferedRisk } from "./transport";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

/** How many of the controls the entry names are already in the register. */
function controlsFact(entry: OfferedRisk): string {
  const inRegister = entry.controls.filter((control) => control.controlId !== null).length;
  const total = entry.controls.length;
  const amount = { count: total, value: formatInlineCount(total) };
  if (inRegister === 0) return translate("risks.noRegisteredControls", amount);
  if (inRegister === total) return translate("risks.controlsCount", amount);
  return translate("risks.linksControls", { ...amount, linked: formatInlineCount(inRegister) });
}

const conflicts: Record<string, string> = {
  get library_changed() { return translate("risks.libraryChanged"); },
  get entry_unavailable() { return translate("risks.alreadyAdded"); },
};

/**
 * Adds common risks from the starter library as active risks: each with suggested likelihood, impact and a mitigation,
 * linked to the starter controls that are already in the register.
 */
export default function StarterRisksDrawer({ access, isOpen, onClose, onAccessChange, onAdded }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
  /** The risks were created; the register shows them as active. */
  onAdded: (count: number) => void;
}) {
  const { t, i18n } = useTranslation("policies-risks-checks");
  const language = i18n.language === "tr" ? "tr" : "en";
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const libraryRead = useQuery({ ...starterRisksQuery(access, language), enabled: isOpen });
  const [selected, setSelected] = useState<string[]>([]);
  const [owner, setOwner] = useState(access.memberId);
  const [error, setError] = useState("");
  const requestId = useRef(createRequestId("starter-risks"));

  useEffect(() => {
    if (!isOpen) return;
    setSelected([]);
    setOwner(access.memberId);
    setError("");
    requestId.current = createRequestId("starter-risks");
  }, [isOpen, access.memberId]);

  const library = libraryRead.data;
  const offered = useMemo(() => library?.entries.filter((entry) => entry.riskId === null) ?? [], [library]);
  const adoptedCount = (library?.entries.length ?? 0) - offered.length;
  const groups = useMemo(() => (library?.categories ?? [])
    .map((category) => ({ ...category, entries: offered.filter((entry) => entry.category === category.id) }))
    .filter((group) => group.entries.length > 0), [library, offered]);

  const adopt = useMutation({
    mutationFn: (input: { entryIds: string[]; ownerMemberId: string; libraryVersion: number }) =>
      adoptStarterRisks(access, { ...input, language, requestId: requestId.current }, withRequestTimeout()),
    onSuccess: (adoption) => {
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
      for (const locale of ["en", "tr"]) {
        void queryClient.invalidateQueries({ queryKey: starterRiskKeys.library(access, locale), exact: true });
      }
      toast.done(t("risks.draftsAdded", { lng: language, count: adoption.created.length, value: formatInlineCount(adoption.created.length) }));
      onAdded(adoption.created.length);
      onClose();
    },
    onError: (failure) => {
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      const conflict = code ? conflicts[code] : undefined;
      setError(conflict ?? t("risks.addFailed"));
      if (conflict) {
        requestId.current = createRequestId("starter-risks");
        void queryClient.invalidateQueries({ queryKey: starterRiskKeys.library(access, language), exact: true });
      }
    },
  });

  const busy = adopt.isPending;
  // A retry of the same choice replays its request; a different choice is a new request.
  const changed = () => {
    requestId.current = createRequestId("starter-risks");
    if (error) setError("");
  };
  const submit = () => {
    if (!library || selected.length === 0) return;
    adopt.mutate({ entryIds: selected, ownerMemberId: owner, libraryVersion: library.version });
  };

  const { showMissing, missingStatus } = useMissingInput(
    library && offered.length > 0 && selected.length === 0 ? ["risks", t("risks.selectOne")] : null, isOpen);

  const content = !library ? (
    libraryRead.isError ? (
      <PageFailure kind="load" title={t("risks.commonFailed")} onRetry={() => void libraryRead.refetch()} />
    ) : (
      <RegionSkeleton label={t("risks.loadingCommon")} rows={3} />
    )
  ) : offered.length === 0 ? (
    <EmptyState
      variant="first-use"
      hint={t("risks.allAdded")}
    >
      {t("risks.noneLeft")}
    </EmptyState>
  ) : (
    <FormSection title={t("risks.risks")} description={t("risks.commonHint", { lng: language })}>
      <PersonPicker access={access} role="operator" label={t("risks.owner")} value={owner}
        labelTooltip={t("risks.ownerHintForCommon")}
        onChange={(value) => { setOwner(value); changed(); }} onAuthFailure={onAccessChange} isRequired isDisabled={busy} />
      <InlineRow>
        <Text role="status" hasTabularNumbers>
          {t("risks.selectedOfTotal", { selected: formatInlineCount(selected.length), total: formatInlineCount(offered.length) })}
        </Text>
        <Button label={t("risks.selectAll")} variant="ghost" isDisabled={busy || selected.length === offered.length}
          onClick={() => { setSelected(offered.map((entry) => entry.id)); changed(); }} />
        <Button label={t("risks.clear")} variant="ghost" isDisabled={busy || selected.length === 0}
          onClick={() => { setSelected([]); changed(); }} />
      </InlineRow>
      <MissingNote status={missingStatus("risks")} />
      {adoptedCount > 0 && (
        <Text color="secondary">
          {t("risks.commonInRegister", { count: adoptedCount, value: formatInlineCount(adoptedCount) })}
        </Text>
      )}
      {groups.map((group) => {
        const ids = group.entries.map((entry) => entry.id);
        const category = t(`risks.categories.${group.id}`, { defaultValue: group.name });
        return (
          <ContentStack key={group.id}>
            <Heading level={3}>{category}</Heading>
            <ChoiceGrid singleColumn>
              <CheckboxList label={t("risks.categoryRisks", { category })} isLabelHidden isDisabled={busy}
                value={selected.filter((id) => ids.includes(id))}
                onChange={(value) => {
                  setSelected((current) => [...current.filter((id) => !ids.includes(id)), ...value]);
                  changed();
                }}>
                {group.entries.map((entry) => {
                  const { likelihood, impact } = riskScoresOf(entry);
                  return (
                    <CheckboxListItem key={entry.id} value={entry.id} label={<Text>{entry.title}</Text>}
                      description={(
                        <TightStack>
                          {/* The scenario opens once the risk is picked: titles and ratings are enough to compare. */}
                          {selected.includes(entry.id) && <Text color="secondary">{entry.riskStatement}</Text>}
                          <InlineFacts items={[
                            t("risks.likelihoodScore", { score: formatInlineCount(likelihood!) }),
                            t("risks.impactScore", { score: formatInlineCount(impact!) }),
                            controlsFact(entry),
                          ]} />
                        </TightStack>
                      )} />
                  );
                })}
              </CheckboxList>
            </ChoiceGrid>
          </ContentStack>
        );
      })}
    </FormSection>
  );

  return (
    <FormDrawer isOpen={isOpen} title={t("risks.addCommon")} size="wide"
      isDirty={selected.length > 0} onClose={onClose} onSubmit={offered.length > 0 ? submit : undefined}
      submitLabel={selected.length > 0 ? t("risks.addCount", { count: selected.length, value: formatInlineCount(selected.length) }) : t("risks.addRisks")}
      cancelLabel={offered.length === 0 && library ? t("risks.close") : t("risks.cancel")}
      isSubmitting={busy} isSubmitDisabled={!library}
      onMissing={showMissing}
      error={error || undefined}>
      {content}
    </FormDrawer>
  );
}
