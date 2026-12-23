import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { useState } from "react";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { useOpenedSettings, type SaveOverRead } from "./useOpenedSettings";
import { TRUST_FRAMEWORK_FORMS } from "../../ui/status/TrustFrameworkStatusText";
import { groupTrustFrameworks } from "./frameworkGroups";
import type { FrameworkSetting, FrameworkStatus, TrustCenterOverview } from "../types";

const NONE = "none";

/** What the form says about each framework, by the key of its group. */
type FormState = Record<string, { status: string; certificateId: string }>;

function publishedDocuments(overview: TrustCenterOverview) {
  return overview.documents.filter((doc) => doc.status === "published");
}

function formState(overview: TrustCenterOverview): FormState {
  const published = publishedDocuments(overview);
  return Object.fromEntries(groupTrustFrameworks(overview.frameworks).map((group) => [group.key, {
    status: group.status ?? NONE,
    certificateId: published.some((doc) => doc.id === group.certificateId) ? group.certificateId ?? NONE : NONE,
  }]));
}

/**
 * DESIGN.md §1.6 FormDialog: what the public page says about each active framework, the status the
 * organisation states and the published document that proves it.
 */
export default function EditFrameworksDialog({
  overview,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  /** The Trust Center as it was when the form opened. */
  overview: TrustCenterOverview;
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
  const published = publishedDocuments(form.read);
  // A framework shipped in parts (SOC 2) is one row; its status and proof are saved on every active part.
  const rows = groupTrustFrameworks(form.read.frameworks).map((group) => ({
    key: group.key,
    packIds: group.packIds,
    name: group.name,
    ...(entered[group.key] ?? { status: NONE, certificateId: NONE }),
  }));
  const certificateOptions = [
    { value: NONE, label: t("framework.none") },
    ...published.map((doc) => ({ value: doc.id, label: doc.publicTitle })),
  ];

  function update(key: string, change: Partial<{ status: string; certificateId: string }>) {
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
      error={error || form.error || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (busy) return;
        const settings = rows.flatMap((row) => row.packIds.map((packId) => ({
          packId,
          status: row.status === NONE ? null : row.status as FrameworkStatus,
          certificateId: row.certificateId === NONE ? null : row.certificateId,
        })));
        void form.save(entered, settings, onSubmit);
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
  onStatus,
  onCertificate,
}: {
  name: string;
  status: string;
  certificateId: string;
  statusOptions: { value: string; label: string }[];
  certificateOptions: { value: string; label: string }[];
  busy: boolean;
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
        onChange={(value) => onCertificate(value ?? NONE)}
      />
    </>
  );
}
