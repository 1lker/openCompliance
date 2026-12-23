import { evidenceText } from "../evidence/messages";
import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DocumentVersionField } from "../controls/DocumentVersionPicker";
import { isControlDate } from "../controls/transport";
import { useDocumentPinAction } from "../controls/useDocumentPinAction";
import type { ApiError } from "../shared/apiError";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPinFields, pinAccessError, todayUtcIso, usePinControlChoices } from "./controlPinning";
import type { DocumentVersion } from "./transport";

/**
 * Wide form drawer opened from `DocumentPeek` to pin a document version directly to one or more
 * controls the signed-in member can change.
 */
export function PinToControlDrawer({
  isOpen,
  access,
  documentId,
  documentTitle,
  versions,
  defaultVersion,
  hasMoreVersions,
  isLoadingMoreVersions,
  onLoadMoreVersions,
  onClose,
  onPinned,
  onAccessChange,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  documentId: string;
  documentTitle: string;
  versions: readonly DocumentVersion[];
  defaultVersion: DocumentVersion | null;
  hasMoreVersions: boolean;
  isLoadingMoreVersions: boolean;
  onLoadMoreVersions: () => void;
  onClose: () => void;
  onPinned: () => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const defaultVersionNumber = defaultVersion?.version ?? null;
  const [selectedVersion, setSelectedVersion] = useState<number | null>(defaultVersionNumber);
  const [selectedControlIds, setSelectedControlIds] = useState<string[]>([]);
  const [evidenceOn, setEvidenceOn] = useState<ISODateString | undefined>(() => todayUtcIso());
  const [submitted, setSubmitted] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const controlChoices = usePinControlChoices(access, isOpen, onAccessChange);
  const pinAction = useDocumentPinAction({ access, onAccessError: pinAccessError(onAccessChange), onPinned });
  const { clear: clearPin } = pinAction;

  useEffect(() => {
    if (!isOpen) return;
    setSelectedVersion(defaultVersionNumber);
    setSelectedControlIds([]);
    setEvidenceOn(todayUtcIso());
    setSubmitted(false);
    setError(null);
    clearPin();
  }, [isOpen, documentId, defaultVersionNumber, clearPin]);

  const activeVersion = versions.find((item) => item.version === selectedVersion) ?? defaultVersion;
  const versionProblem = activeVersion === null ? t("evidence.chooseAVersion") : null;
  const controlsProblem = selectedControlIds.length === 0 ? t("evidence.chooseAtLeastOneControl") : null;
  const dateProblem = !evidenceOn || !isControlDate(evidenceOn) ? t("evidence.enterTheEvidenceDate") : null;
  const missing = versionProblem ?? controlsProblem ?? dateProblem;

  function submit() {
    setSubmitted(true);
    if (pinAction.busy || missing || !activeVersion || !evidenceOn) return;
    const targets = selectedControlIds
      .map((id) => controlChoices.controls.find((control) => control.id === id))
      .filter((control): control is NonNullable<typeof control> => control !== undefined);
    if (targets.length === 0) {
      setError(evidenceText("evidence.reloadTheControlsListAndChooseAgain"));
      return;
    }
    setError(null);
    void pinAction.pin({ documentId, version: activeVersion.version, evidenceOn }, { controls: targets });
  }

  return (
    <FormDrawer
      inlineFooterActions="share"
      isOpen={isOpen && activeVersion !== null}
      title={t("evidence.pinToControl")}
      subtitle={documentTitle}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("evidence.pinToControl")}
      isSubmitting={pinAction.busy}
      isDirty={selectedControlIds.length > 0 || selectedVersion !== defaultVersionNumber}
      disabledReason={submitted && missing ? missing : undefined}
      error={error ?? (pinAction.error || undefined)}
    >
      <DocumentVersionField
        versions={versions}
        value={activeVersion?.version}
        onChange={setSelectedVersion}
        isLoading={isLoadingMoreVersions}
        isDisabled={pinAction.busy}
        onLoadOlder={hasMoreVersions ? onLoadMoreVersions : undefined}
      />
      <ControlPinFields
        label={t("evidence.controls")}
        controls={controlChoices.controls}
        isLoading={controlChoices.isLoading}
        isLoadingAll={controlChoices.isLoadingAll}
        isDenied={controlChoices.isDenied}
        isLoadError={controlChoices.isLoadError}
        hasNextPage={controlChoices.hasNextPage}
        isFetchingNextPage={controlChoices.isFetchingNextPage}
        onFetchNextPage={() => void controlChoices.fetchNextPage()}
        onRetryLoad={() => void controlChoices.refetch()}
        selectedIds={selectedControlIds}
        onSelectIds={setSelectedControlIds}
        evidenceOn={evidenceOn}
        onEvidenceOnChange={setEvidenceOn}
        controlsProblem={submitted ? controlsProblem : null}
        evidenceOnProblem={submitted ? dateProblem : null}
        showDateWhenEmpty
        isDisabled={pinAction.busy}
      />
    </FormDrawer>
  );
}
