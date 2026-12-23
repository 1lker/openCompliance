import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { useState } from "react";
import { formatDate } from "../../ui/format";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { useOpenedSettings, type SaveOverRead } from "./useOpenedSettings";
import { TRUST_FRAMEWORK_FORMS } from "../../ui/status/TrustFrameworkStatusText";
import { groupTrustFrameworks } from "./frameworkGroups";
import type { FrameworkSetting, FrameworkStatus, TrustCenterOverview } from "../types";

const NONE = "none";

/** What the form says about each framework, by the key of its group. */
type FormState = Record<string, { status: string; certificateId: string }>;

type FieldNote = { type: "error" | "warning"; message: string };

function publishedDocuments(overview: TrustCenterOverview) {
  return overview.documents.filter((doc) => doc.status === "published");
}

function formState(overview: TrustCenterOverview): FormState {
  const published = publishedDocuments(overview);
  return Object.fromEntries(groupTrustFrameworks(overview.frameworks).map((group) => {
    const proofs = overview.frameworks
      .filter((part) => group.packIds.includes(part.packId))
      .flatMap((part) => published.find((doc) => doc.id === part.certificateId) ?? []);
    // Parts can name different documents. An ended one decides what visitors read, so it is the one to replace.
    const proof = proofs.find((doc) => doc.expired) ?? proofs[0];
    return [group.key, { status: group.status ?? NONE, certificateId: proof?.id ?? NONE }];
  }));
}

/**
 * What `entered` saves over `read`. A framework shipped in parts (SOC 2) is one row: a changed field goes to every
 * active part, and an untouched one leaves each part with what it has. A new status rests on the document shown, so a
 * part without one names it too.
 */
function settingsToSave(read: TrustCenterOverview, entered: FormState): FrameworkSetting[] {
  const opened = formState(read);
  const published = new Set(publishedDocuments(read).map((doc) => doc.id));
  return groupTrustFrameworks(read.frameworks).flatMap((group) => {
    const before = opened[group.key]!;
    const now = entered[group.key] ?? before;
    const chosen = now.certificateId === NONE ? null : now.certificateId;
    const restated = now.status !== before.status;
    return read.frameworks.filter((part) => group.packIds.includes(part.packId)).map((part) => {
      const own = part.certificateId && published.has(part.certificateId) ? part.certificateId : null;
      return {
        packId: part.packId,
        status: !restated ? part.status : now.status === NONE ? null : now.status as FrameworkStatus,
        certificateId: now.certificateId !== before.certificateId ? chosen : own ?? (restated ? chosen : null),
      };
    });
  });
}

/**
 * DESIGN.md §1.6 FormDialog: what the public page says about each active framework, the status the
 * organisation states and the published document that proves it.
 */
export default function EditFrameworksDialog({
  overview,
  documents,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  /** The Trust Center as it was when the form opened. */
  overview: TrustCenterOverview;
  /** The documents as last read: one can pass its last valid day while the form is open. */
  documents: TrustCenterOverview["documents"];
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: SaveOverRead<FrameworkSetting[]>;
}) {
  const { t } = useTranslation("trust-center");
  const statusOptions = [
    { value: NONE, label: t("framework.unset") },
    ...(Object.keys(TRUST_FRAMEWORK_FORMS) as FrameworkStatus[]).map((value) => ({
      value,
      label: t(`framework.${value}`),
    })),
  ];
  const [entered, setEntered] = useState(() => formState(overview));
  const [edited, setEdited] = useState(false);
  const form = useOpenedSettings<FormState>(overview, {
    values: formState,
    fields: (saved) => groupTrustFrameworks(saved.frameworks).map((group) => ({
      key: group.key,
      label: group.name,
      show: (values) => {
        const value = values[group.key];
        const proof = saved.documents.find((doc) => doc.id === value?.certificateId);
        return [
          statusOptions.find((option) => option.value === value?.status)?.label,
          proof?.publicTitle,
        ].filter(Boolean).join(" · ");
      },
    })),
    apply: setEntered,
  });
  const published = publishedDocuments(form.read).map((doc) => documents.find((latest) => latest.id === doc.id) ?? doc);
  const ended = new Set(published.filter((doc) => doc.expired).map((doc) => doc.id));
  const rows = groupTrustFrameworks(form.read.frameworks).map((group) => ({
    key: group.key,
    name: group.name,
    ...(entered[group.key] ?? { status: NONE, certificateId: NONE }),
    endedProofs: form.read.frameworks
      .filter((part) => group.packIds.includes(part.packId) && part.certificateId && ended.has(part.certificateId))
      .map((part) => part.certificateId),
  }));
  /**
   * An ended proof already took "Compliant" off the page. Taking it off may not bring the word back, and another ended
   * document proves no more than the first.
   */
  const needsProof = (row: (typeof rows)[number]) => row.endedProofs.length > 0 && row.status === "compliant"
    && !row.endedProofs.includes(row.certificateId)
    && (row.certificateId === NONE || ended.has(row.certificateId));
  const proofNeeded = t("framework.proofNeeded");
  /** Read again after a refusal, the form marks the framework itself; an edit answers the refusal. */
  const refusal = error === proofNeeded && (edited || rows.some(needsProof)) ? "" : error;
  const certificateOptions = [
    { value: NONE, label: t("framework.none") },
    ...published.map((doc) => ({
      value: doc.id,
      label: doc.publicTitle,
      description: ended.has(doc.id) && doc.validUntil
        ? t("framework.endedDocument", { date: formatDate(doc.validUntil) })
        : undefined,
    })),
  ];

  /** What stands under a row's document: why the row can't be saved so, or that the chosen document ended. */
  function proofNote(row: (typeof rows)[number]): FieldNote | undefined {
    if (needsProof(row)) return { type: "error", message: proofNeeded };
    const validUntil = ended.has(row.certificateId)
      ? published.find((doc) => doc.id === row.certificateId)?.validUntil
      : undefined;
    if (!validUntil) return undefined;
    const date = formatDate(validUntil);
    return {
      type: "warning",
      message: row.status === "compliant" ? t("framework.proofExpired", { date }) : t("framework.endedDocument", { date }),
    };
  }

  function update(key: string, change: Partial<{ status: string; certificateId: string }>) {
    setEdited(true);
    setEntered((current) => ({ ...current, [key]: { ...(current[key] ?? { status: NONE, certificateId: NONE }), ...change } }));
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={t("framework.edit")}
      subtitle={t("framework.hint")}
      submitLabel={t("save")}
      isSubmitting={busy}
      isSubmitDisabled={rows.some(needsProof)}
      disabledReason={rows.some(needsProof) ? proofNeeded : undefined}
      error={refusal || form.error || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (busy) return;
        setEdited(false);
        void form.save(entered, entered, (read, draft) => onSubmit(read, settingsToSave(read, draft)));
      }}
    >
      {form.changes.length > 0 && <SavedChangesNotice changes={form.changes} />}
      {rows.map((row) => (
        <FrameworkFields
          key={row.key}
          name={row.name}
          status={row.status}
          certificateId={row.certificateId}
          statusOptions={statusOptions}
          certificateOptions={certificateOptions}
          busy={busy}
          proofNote={proofNote(row)}
          onStatus={(status) => update(row.key, { status })}
          onCertificate={(certificateId) => update(row.key, { certificateId })}
        />
      ))}
    </FormDialog>
  );
}

function FrameworkFields({
  name,
  status,
  certificateId,
  statusOptions,
  certificateOptions,
  busy,
  proofNote,
  onStatus,
  onCertificate,
}: {
  name: string;
  status: string;
  certificateId: string;
  statusOptions: { value: string; label: string }[];
  certificateOptions: { value: string; label: string; description?: string }[];
  busy: boolean;
  proofNote?: FieldNote;
  onStatus: (value: string) => void;
  onCertificate: (value: string) => void;
}) {
  const { t } = useTranslation("trust-center");
  return (
    <>
      <Selector
        label={t("framework.status", { name })}
        value={status}
        options={statusOptions}
        isDisabled={busy}
        onChange={(value) => onStatus(value ?? NONE)}
      />
      <Selector
        label={t("framework.proof", { name })}
        labelTooltip={t("framework.document")}
        value={certificateId}
        options={certificateOptions}
        isDisabled={busy || certificateOptions.length === 1}
        status={proofNote}
        onChange={(value) => onCertificate(value ?? NONE)}
      />
    </>
  );
}
