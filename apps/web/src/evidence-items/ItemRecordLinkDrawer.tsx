import { Selector } from "@astryxdesign/core/Selector";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";
import { formatDate } from "../ui/format";
import { FormSection } from "../ui/forms/FormSection";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { evidenceItemKeys } from "./queryKeys";
import { listItemRecordChoices, type EvidenceItem, type ItemRecordChoice, type LinkedRecord } from "./transport";

/** A choice and a link name the same record: the same policy, or the one statement of the workspace. */
const recordKey = ({ kind, policyId }: Pick<LinkedRecord, "kind" | "policyId">) => policyId ?? kind;

/** Chooses the approved policy, or the approved Statement of Applicability, that stands behind one evidence item. */
export function ItemRecordLinkDrawer({ isOpen, access, controlId, item, busy, error, onLink, onClose, onAccessError }: {
  isOpen: boolean;
  access: WorkspaceAccess;
  controlId: string;
  item: EvidenceItem;
  busy: boolean;
  error: string;
  onLink: (choice: ItemRecordChoice) => void;
  onClose: () => void;
  onAccessError: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const [chosen, setChosen] = useState("");
  const read = useQuery({
    queryKey: evidenceItemKeys.recordChoices(access, controlId),
    queryFn: ({ signal }) => listItemRecordChoices(access, controlId, withRequestTimeout(signal)),
    enabled: isOpen,
  });
  const failure = read.error;
  useEffect(() => { if (failure) onAccessError(failure); }, [failure, onAccessError]);

  const linked = new Set(item.records.map(recordKey));
  const choices = read.data?.filter((choice) => !linked.has(recordKey(choice)));
  const choice = choices?.find((candidate) => recordKey(candidate) === chosen);
  const { showMissing, missingStatus } = useMissingInput(choice ? null : ["record", t("chooseAPolicyOrStatement")], isOpen);
  return (
    <FormDrawer
      isOpen={isOpen}
      title={t("linkApprovedPolicy")}
      subtitle={item.name}
      onClose={onClose}
      onSubmit={() => { if (choice) onLink(choice); }}
      submitLabel={t("linkApprovedPolicy")}
      isSubmitting={busy}
      isSubmitDisabled={!choices || choices.length === 0}
      disabledReason={choices?.length === 0 ? t("publishAPolicyFirst") : undefined}
      onMissing={showMissing}
      isDirty={chosen !== ""}
      error={error || undefined}
    >
      <FormSection title={t("policyOrStatement")} description={t("theItemAlwaysCountsTheApprovedVersion")}>
        {read.isError && !read.data
          ? <PageFailure kind="load" title={t("couldNotLoadApprovedPolicies")} isRetrying={read.isFetching} onRetry={() => void read.refetch()} />
          : (
            <Selector
              label={t("policyOrStatement")}
              isLabelHidden
              placeholder={t("chooseAPolicyOrStatement")}
              value={chosen}
              onChange={(next) => setChosen(next ?? "")}
              options={(choices ?? []).map((candidate) => ({
                value: recordKey(candidate),
                label: [candidate.title, t("versionNumber", { value: candidate.version }), formatDate(candidate.evidenceOn)].join(" · "),
              }))}
              isLoading={read.isPending}
              status={missingStatus("record")}
              isDisabled={busy || !choices || choices.length === 0}
            />
          )}
      </FormSection>
    </FormDrawer>
  );
}
