import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { isAuthError, type ApiError } from "../../shared/apiError";
import { createRequestId } from "../../shared/requestId";
import { RecordChangedError, saveOverRead, type SavedField } from "../../shared/savedChanges";
import { withRequestTimeout } from "../../shared/timeouts";
import { useActionToast } from "../../ui/feedback";
import { useNewerRecord } from "../../ui/forms/useNewerRecord";
import { doraRegisterKey } from "./queries";
import { readDoraRegister, type DoraRegister, type RegisterList } from "./transport";

const same = (left: unknown, right: unknown) => JSON.stringify(left) === JSON.stringify(right);

/** The draft of one numbered row of a register list, and its save; without a `number` a new row. */
export function useListRow<T extends { number?: number | null }>({ access, list, number, empty, fields, requestName, savedText, toSave, listOf, saveList, onAccessChange, onClose }: {
  access: WorkspaceAccess;
  list: RegisterList<T>;
  number: number | null;
  empty: T;
  fields: SavedField<T>[];
  requestName: string;
  savedText: string;
  toSave: (row: T) => T;
  listOf: (register: DoraRegister) => RegisterList<T>;
  saveList: (access: WorkspaceAccess, write: { expectedRevision: number; requestId: string; items: T[] }) => Promise<void>;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const client = useQueryClient();
  const toast = useActionToast();
  // As the form opened it: a background read must not make a save write over a change unseen.
  const [read, setRead] = useState(list);
  const find = ({ items }: RegisterList<T>) => number === null ? undefined : items.find((item) => item.number === number);
  const saved = find(read);
  const [initial] = useState(saved ?? empty);
  const [draft, setDraft] = useState(initial);
  const request = useRef(createRequestId(requestName));
  const change = (next: Partial<T>) => {
    request.current = createRequestId(requestName);
    setDraft((last) => ({ ...last, ...next }));
  };
  const save = useMutation({
    mutationFn: () => saveOverRead({
      opened: read,
      save: (current) => {
        const row = toSave(draft);
        const isKnown = find(current) !== undefined;
        const items = isKnown ? current.items.map((item) => item.number === number ? row : item) : [...current.items, { ...row, number: null }];
        return saveList(access, { expectedRevision: current.revision, requestId: request.current, items });
      },
      reload: async () => listOf(await readDoraRegister(access, withRequestTimeout())),
      changesForm: (current) => !same(find(current), find(read)),
    }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: doraRegisterKey(access), exact: true });
      toast.done(savedText);
      onClose();
    },
    onError: (failure) => {
      if (failure instanceof RecordChangedError) setRead(failure.saved as RegisterList<T>);
      else if (isAuthError(failure)) onAccessChange(failure);
    },
  });
  // A colleague removed the row while the form was open.
  const isGone = number !== null && !saved;
  const error = !save.isError ? undefined
    : isGone ? tVendor("records.gone")
      : save.error instanceof RecordChangedError ? undefined : tVendor("writeFailed");
  const newer = useNewerRecord<T>({
    record: saved && read, valuesOf: () => saved ?? initial, draft, fields, apply: change, isBusy: save.isPending, hasError: !!error, resend: submit,
  });
  function submit() {
    newer.onSave();
    save.mutate();
  }
  const isDirty = !same(draft, saved ?? initial);
  return {
    draft, change, others: read.items.filter((item) => item.number !== number), changes: newer.changes,
    form: {
      cancelLabel: tVendor("cancel"), isSubmitting: save.isPending, isDirty, error, onSubmit: submit, onClose,
      disabledReason: number !== null && !isDirty && !isGone ? tVendor("changeRequired") : undefined,
    },
  };
}
