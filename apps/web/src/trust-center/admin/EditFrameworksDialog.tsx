import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { useState } from "react";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { TRUST_FRAMEWORK_FORMS } from "../../ui/status/TrustFrameworkStatusText";
import { groupTrustFrameworks } from "./frameworkGroups";
import type { FrameworkSetting, FrameworkStatus, TrustCenterDocument, TrustCenterFramework } from "../types";

const NONE = "none";

/**
 * DESIGN.md §1.6 FormDialog: what the public page says about each active framework, the status the
 * organisation states and the published document that proves it.
 */
export default function EditFrameworksDialog({
  frameworks,
  documents,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  frameworks: readonly TrustCenterFramework[];
  documents: readonly TrustCenterDocument[];
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (frameworks: FrameworkSetting[]) => void;
}) {
  const { t } = useTranslation("trust-center");
  const published = documents.filter((doc) => doc.status === "published");
  // A framework shipped in parts (SOC 2) is one row; its status and proof are saved on every active part.
  const [rows, setRows] = useState(() => groupTrustFrameworks(frameworks).map((group) => ({
    key: group.key,
    packIds: group.packIds,
    name: group.name,
    status: group.status ?? NONE,
    certificateId: published.some((doc) => doc.id === group.certificateId) ? group.certificateId ?? NONE : NONE,
  })));
  const statusOptions = [
    { value: NONE, label: t("framework.unset") },
    ...(Object.keys(TRUST_FRAMEWORK_FORMS) as FrameworkStatus[]).map((value) => ({
      value,
      label: t(`framework.${value}`),
    })),
  ];
  const certificateOptions = [
    { value: NONE, label: t("framework.none") },
    ...published.map((doc) => ({ value: doc.id, label: doc.publicTitle })),
  ];

  function update(key: string, change: Partial<{ status: string; certificateId: string }>) {
    setRows((current) => current.map((row) => (row.key === key ? { ...row, ...change } : row)));
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={t("framework.edit")}
      subtitle={t("framework.hint")}
      submitLabel={t("save")}
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (busy) return;
        onSubmit(rows.flatMap((row) => row.packIds.map((packId) => ({
          packId,
          status: row.status === NONE ? null : row.status as FrameworkStatus,
          certificateId: row.certificateId === NONE ? null : row.certificateId,
        }))));
      }}
    >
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
