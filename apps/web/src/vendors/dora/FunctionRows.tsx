import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { ApiError, isAuthError } from "../../shared/apiError";
import { createRequestId } from "../../shared/requestId";
import { saveOverRead } from "../../shared/savedChanges";
import { withRequestTimeout } from "../../shared/timeouts";
import { useActionToast } from "../../ui/feedback";
import { InlineFacts, ListRow, Rows } from "../../ui/layout";
import { ConfirmDialog } from "../../ui/overlay/Dialogs";
import { MissingFactsText } from "../../ui/status/MissingFactsText";
import { formatInlineCount } from "../labels";
import { MissingFacts } from "./MissingFacts";
import { doraRegisterKey } from "./queries";
import { functionsOf, readDoraRegister, saveDoraFunctions, type DoraFunction, type DoraRegister } from "./transport";

/** The financial entity's functions, each with what the register still lacks about it. */
export function FunctionRows({ register, onOpen, onRemove }: {
  register: DoraRegister;
  onOpen: (number: number) => void;
  onRemove: (row: DoraFunction) => void;
}) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  return (
    <Rows aria-label={t("functions")}>
      {register.functions.map(({ function: row, missing, contracts }) => {
        const facts = [
          `F${row.number}`,
          ...(row.isSupport ? [t("supportFunction")] : row.activity ? [<bdi>{row.activity}</bdi>] : []),
          ...(row.criticality === "yes" ? [t("critical")] : []),
          ...(contracts > 0 ? [t("contracts", { count: contracts, number: formatInlineCount(contracts) })] : []),
        ];
        return (
          <ListRow key={row.number} title={row.name} onActivate={() => onOpen(row.number!)} wrapMeta keepsMenuSlot
            status={<MissingFactsText count={missing.length} />}
            meta={<InlineFacts items={facts} />}
            body={missing.length > 0 ? <MissingFacts gaps={missing} /> : undefined}
            menu={contracts === 0 ? (
              <MoreMenu label={tVendor("moreActions", { name: row.name })} alignment="end"
                items={[{ label: tVendor("remove"), variant: "destructive", onClick: () => onRemove(row) }]} />
            ) : undefined} />
        );
      })}
    </Rows>
  );
}

/** The question before a function leaves the register. The server refuses it once a contract names the function. */
export function RemoveFunction({ access, register, row, onAccessChange, onClose }: {
  access: WorkspaceAccess;
  register: DoraRegister;
  row: DoraFunction;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  const client = useQueryClient();
  const toast = useActionToast();
  const [opened] = useState(() => functionsOf(register));
  const [requestId] = useState(() => createRequestId("dora-function"));
  const remove = useMutation({
    mutationFn: () => saveOverRead({
      opened,
      save: async ({ revision, items }) => {
        const rest = items.filter(({ number }) => number !== row.number);
        // A colleague removed it first: it is gone, as asked.
        if (rest.length < items.length) await saveDoraFunctions(access, { expectedRevision: revision, requestId, items: rest });
      },
      reload: async () => functionsOf(await readDoraRegister(access, withRequestTimeout())),
      changesForm: () => false,
    }),
    onSuccess: () => {
      toast.done(t("functionRemoved"));
      onClose();
    },
    onError: (failure) => {
      if (isAuthError(failure)) onAccessChange(failure);
    },
    onSettled: () => void client.invalidateQueries({ queryKey: doraRegisterKey(access), exact: true }),
  });
  const error = !remove.isError ? undefined
    : remove.error instanceof ApiError && remove.error.code === "dora_function_in_use" ? t("functionInUse") : tVendor("writeFailed");
  return (
    <ConfirmDialog title={tVendor("records.confirm", { name: row.name })} description={t("removeFunction", { id: `F${row.number}` })}
      actionLabel={tVendor("remove")} actionVariant="destructive" cancelLabel={tVendor("cancel")} isBusy={remove.isPending}
      error={error} onClose={onClose} onConfirm={() => remove.mutate()} />
  );
}
