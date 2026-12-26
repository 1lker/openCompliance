import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { ApiError, isAuthError } from "../../shared/apiError";
import { createRequestId } from "../../shared/requestId";
import { saveOverRead } from "../../shared/savedChanges";
import { withRequestTimeout } from "../../shared/timeouts";
import { useActionToast } from "../../ui/feedback";
import { ConfirmDialog } from "../../ui/overlay/Dialogs";
import { doraRegisterKey } from "./queries";
import { readDoraRegister, type DoraRegister, type RegisterList } from "./transport";

/** The server's answers when another record names the row. */
const IN_USE = ["dora_function_in_use", "dora_unit_in_use"];

/** The question before a row leaves one of the register's lists. The server refuses it once another record names the row. */
export function RemoveRow<T extends { number?: number | null; name: string }>({ access, register, row, requestName, words, listOf, saveList, onAccessChange, onClose }: {
  access: WorkspaceAccess;
  register: DoraRegister;
  row: T;
  requestName: string;
  words: { question: string; done: string; inUse: string };
  listOf: (register: DoraRegister) => RegisterList<T>;
  saveList: (access: WorkspaceAccess, write: { expectedRevision: number; requestId: string; items: T[] }) => Promise<void>;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const client = useQueryClient();
  const toast = useActionToast();
  const [opened] = useState(() => listOf(register));
  const [requestId] = useState(() => createRequestId(requestName));
  const remove = useMutation({
    mutationFn: () => saveOverRead({
      opened,
      save: async ({ revision, items }) => {
        const rest = items.filter(({ number }) => number !== row.number);
        // A colleague removed it first: it is gone, as asked.
        if (rest.length < items.length) await saveList(access, { expectedRevision: revision, requestId, items: rest });
      },
      reload: async () => listOf(await readDoraRegister(access, withRequestTimeout())),
      changesForm: () => false,
    }),
    onSuccess: () => {
      toast.done(words.done);
      onClose();
    },
    onError: (failure) => {
      if (isAuthError(failure)) onAccessChange(failure);
    },
    onSettled: () => void client.invalidateQueries({ queryKey: doraRegisterKey(access), exact: true }),
  });
  const error = !remove.isError ? undefined
    : remove.error instanceof ApiError && IN_USE.includes(remove.error.code ?? "") ? words.inUse : tVendor("writeFailed");
  return (
    <ConfirmDialog title={tVendor("records.confirm", { name: row.name })} description={words.question}
      actionLabel={tVendor("remove")} actionVariant="destructive" cancelLabel={tVendor("cancel")} isBusy={remove.isPending}
      error={error} onClose={onClose} onConfirm={() => remove.mutate()} />
  );
}
