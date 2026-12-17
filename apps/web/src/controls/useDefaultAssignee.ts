import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";
import { evidenceRequestKeys, readEvidenceRequestDefault, type DefaultAssignee } from "./evidenceRequestTransport";

/**
 * The assignee field of a new evidence request, opened on the member who stands behind the control: its evidence
 * assignee, else the holder of its responsibility, else its owner. The default fills the field only while the person
 * filling the form has not chosen anyone; a failed read leaves the field empty, as it was before defaults existed.
 */
export function useDefaultAssignee(access: WorkspaceAccess, controlId: string | undefined): {
  assigneeMemberId: string;
  /** Sets the assignee the person chose; from then on the default never replaces it. */
  choose: (memberId: string) => void;
  /** Whether `memberId` is the offered default, which the server already found eligible. */
  isDefault: (memberId: string) => boolean;
  /** Whether the field holds something the person chose themselves. */
  isChosen: boolean;
  /** Names the default so the picker shows it before any search. */
  knownPeople: readonly PersonRecord[] | undefined;
  /** Why the shown member is the default; undefined once the person chose someone else. */
  reason: string | undefined;
} {
  const { t } = useTranslation("controls-frameworks");
  const query = useQuery({
    queryKey: evidenceRequestKeys.defaultAssignee(access, controlId ?? ""),
    enabled: controlId !== undefined,
    queryFn: ({ signal }) => readEvidenceRequestDefault(access, controlId ?? "", withRequestTimeout(signal)),
    retry: false,
    staleTime: 0,
  });
  const suggestion: DefaultAssignee | null = controlId !== undefined && query.isSuccess && !query.isFetching ? query.data : null;
  const [chosen, setChosen] = useState<string | undefined>(undefined);
  // A new control starts over: what was chosen for another control says nothing about this one.
  const control = useRef(controlId);
  useEffect(() => {
    if (control.current === controlId) return;
    control.current = controlId;
    setChosen(undefined);
  }, [controlId]);
  const assigneeMemberId = chosen ?? suggestion?.memberId ?? "";
  const showsDefault = suggestion !== null && assigneeMemberId === suggestion.memberId;
  return {
    assigneeMemberId,
    choose: setChosen,
    isDefault: (memberId) => suggestion !== null && memberId === suggestion.memberId,
    isChosen: chosen !== undefined && chosen !== (suggestion?.memberId ?? ""),
    knownPeople: suggestion ? [suggestion.person] : undefined,
    reason: !showsDefault ? undefined
      : suggestion.source === "responsibility"
        ? t("defaultAssigneeHoldsResponsibility", { name: suggestion.responsibilityName ?? "" })
        : suggestion.source === "control_assignee" ? t("defaultAssigneeIsControlAssignee") : t("defaultAssigneeOwnsControl"),
  };
}
