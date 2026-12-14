import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState, type ReactNode } from "react";
import "./dropzone.css";

/** Where one chosen file is: waiting for the form's submit, on its way (0–100), stored, or refused with a reason. */
export type DropzoneFileState =
  | { kind: "ready" }
  | { kind: "uploading"; percent?: number }
  | { kind: "done" }
  | { kind: "failed"; reason: string };

export function fileKey(file: File): string {
  return `${file.name}:${file.size}:${file.lastModified}`;
}

function sizeText(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function FilePreview({ file }: { file: File }) {
  // Image previews need `blob:` in the server's `img-src` (security_headers.rs allows only 'self' today).
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    if (!file.type.startsWith("image/")) return;
    const next = URL.createObjectURL(file);
    setUrl(next);
    return () => {
      URL.revokeObjectURL(next);
      setUrl(null);
    };
  }, [file]);
  return (
    <span className="oc-dropzone-preview" aria-hidden="true">
      {url ? <img src={url} alt="" /> : <Icon icon="oc:policies" size="md" color="secondary" />}
    </span>
  );
}

function stateLine(state: DropzoneFileState | undefined, problem: string | undefined): ReactNode {
  if (problem) return <Text type="supporting" color="secondary">{problem}</Text>;
  switch (state?.kind) {
    case "uploading":
      return state.percent === undefined
        ? <ProgressBar label="Uploading" isLabelHidden isIndeterminate />
        : <ProgressBar label="Uploading" isLabelHidden value={state.percent} />;
    case "done":
      return <Text type="supporting" color="secondary">Uploaded</Text>;
    case "failed":
      return <Text type="supporting" color="secondary">{state.reason}</Text>;
    default:
      return null;
  }
}

/**
 * The one file drop area for every upload form: a dashed Astryx `FileInput` dropzone that says what it takes and how
 * large, then one row per chosen file with a preview, its size, its progress while it uploads, and Remove.
 * With `isMultiple` it collects several files (each drop adds to the list); without it a new file replaces the old one.
 * A file the form refuses (`problemFor`) keeps its row and says why, so the reader removes exactly that one.
 */
export function FileDropzone({
  label,
  description,
  accept,
  files,
  onChange,
  isMultiple = false,
  isDisabled = false,
  isRequired = false,
  states,
  problemFor,
  status,
}: {
  label: string;
  /** What it takes and the size limit: `PDF, PNG, JPEG, plain text, CSV, up to 8.0 MiB each.` */
  description?: string;
  accept?: string;
  files: readonly File[];
  onChange: (files: File[]) => void;
  isMultiple?: boolean;
  isDisabled?: boolean;
  isRequired?: boolean;
  states?: Readonly<Record<string, DropzoneFileState>>;
  problemFor?: (file: File) => string | undefined;
  status?: { type: "error"; message: string };
}) {
  const placeholder = files.length > 0
    ? (isMultiple ? "Drop more files here, or choose files" : "Drop another file here to replace it, or choose a file")
    : (isMultiple ? "Drop files here, or choose files" : "Drop a file here, or choose a file");

  function add(next: File | File[] | null) {
    const chosen = next === null ? [] : Array.isArray(next) ? next : [next];
    if (chosen.length === 0) return;
    if (!isMultiple) {
      onChange(chosen.slice(0, 1));
      return;
    }
    const known = new Set(files.map(fileKey));
    onChange([...files, ...chosen.filter((file) => !known.has(fileKey(file)))]);
  }

  return (
    <VStack gap={2}>
      <FileInput
        mode="dropzone"
        label={label}
        description={description}
        accept={accept}
        isMultiple={isMultiple}
        isDisabled={isDisabled}
        isRequired={isRequired}
        placeholder={placeholder}
        value={isMultiple ? [] : null}
        onChange={add}
        status={status}
      />
      {files.length > 0 && (
        <ul className="oc-dropzone-files" aria-label={`Chosen files, ${files.length}`}>
          {files.map((file) => {
            const key = fileKey(file);
            const state = states?.[key];
            const problem = problemFor?.(file);
            const line = stateLine(state, problem);
            return (
              <li key={key} className="oc-dropzone-file" data-problem={problem || state?.kind === "failed" ? "true" : undefined}>
                <FilePreview file={file} />
                <VStack gap={1} className="oc-dropzone-file-body">
                  <HStack gap={2} vAlign="center" justify="between">
                    <Text className="oc-dropzone-file-name">{file.name}</Text>
                    <Text type="supporting" color="secondary" hasTabularNumbers className="oc-dropzone-file-size">
                      {state?.kind === "uploading" && state.percent !== undefined
                        ? `${state.percent}% · ${sizeText(file.size)}`
                        : state?.kind === "ready" ? `${sizeText(file.size)} · Waiting` : sizeText(file.size)}
                    </Text>
                  </HStack>
                  {line}
                </VStack>
                <Button
                  label={`Remove ${file.name}`}
                  variant="ghost"
                  size="sm"
                  isIconOnly
                  icon={<Icon icon="close" size="sm" />}
                  tooltip="Remove"
                  isDisabled={isDisabled || state?.kind === "uploading"}
                  onClick={() => onChange(files.filter((candidate) => fileKey(candidate) !== key))}
                />
              </li>
            );
          })}
        </ul>
      )}
    </VStack>
  );
}
