import { Selector } from "@astryxdesign/core/Selector";
import { useState } from "react";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { TRUST_FRAMEWORK_FORMS } from "../../ui/status/TrustFrameworkStatusText";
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
  const published = documents.filter((doc) => doc.status === "published");
  const [rows, setRows] = useState(() => frameworks.map((framework) => ({
    packId: framework.packId,
    name: framework.name,
    status: framework.status ?? NONE,
    certificateId: published.some((doc) => doc.id === framework.certificateId) ? framework.certificateId ?? NONE : NONE,
  })));
  const statusOptions = [
    { value: NONE, label: "Not stated" },
    ...(Object.keys(TRUST_FRAMEWORK_FORMS) as FrameworkStatus[]).map((value) => ({
      value,
      label: TRUST_FRAMEWORK_FORMS[value].label,
    })),
  ];
  const certificateOptions = [
    { value: NONE, label: "No document" },
    ...published.map((doc) => ({ value: doc.id, label: doc.publicTitle })),
  ];

  function update(packId: string, change: Partial<{ status: string; certificateId: string }>) {
    setRows((current) => current.map((row) => (row.packId === packId ? { ...row, ...change } : row)));
  }

  return (
    <FormDialog
      isOpen
      title="Edit framework status"
      subtitle="Shown beside each framework on the public Trust Center."
      submitLabel="Save changes"
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (busy) return;
        onSubmit(rows.map((row) => ({
          packId: row.packId,
          status: row.status === NONE ? null : row.status as FrameworkStatus,
          certificateId: row.certificateId === NONE ? null : row.certificateId,
        })));
      }}
    >
      {rows.map((row) => (
        <FrameworkFields
          key={row.packId}
          name={row.name}
          status={row.status}
          certificateId={row.certificateId}
          statusOptions={statusOptions}
          certificateOptions={certificateOptions}
          busy={busy}
          onStatus={(status) => update(row.packId, { status })}
          onCertificate={(certificateId) => update(row.packId, { certificateId })}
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
  return (
    <>
      <Selector
        label={`${name} status`}
        value={status}
        options={statusOptions}
        isDisabled={busy}
        onChange={(value) => onStatus(value ?? NONE)}
      />
      <Selector
        label={`${name} proof`}
        description="A published document, such as a certificate or an audit report."
        value={certificateId}
        options={certificateOptions}
        isDisabled={busy || certificateOptions.length === 1}
        onChange={(value) => onCertificate(value ?? NONE)}
      />
    </>
  );
}
