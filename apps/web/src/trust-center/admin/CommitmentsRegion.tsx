import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useActionToast } from "../../ui/feedback";
import { formatCount } from "../../ui/format";
import { ListRow, Rows } from "../../ui/layout";
import { ConfirmDialog, FormDialog } from "../../ui/overlay/Dialogs";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { Region } from "../../ui/Region";
import { PREVIEW_LINES } from "./constants";
import { withItem, withItemMoved, type ListedItem } from "./listChange";
import { COMMITMENT_ICON_NAMES, COMMITMENT_ICONS } from "../public/commitmentIcons";
import { EmptyState } from "../../ui/states";
import { stopUnlessDeferred } from "../../ui/overlay/formAuthGuard";
import {
  TRUST_CENTER_COMMITMENT_DESCRIPTION_MAX_CHARS,
  TRUST_CENTER_COMMITMENT_GROUP_MAX_CHARS,
  TRUST_CENTER_COMMITMENT_LABEL_MAX_CHARS,
  TRUST_CENTER_COMMITMENT_MAX,
  TRUST_CENTER_COMMITMENT_TITLE_MAX_CHARS,
  type CommitmentIcon,
  type TrustCenterCommitment,
} from "../types";

type Problems = { title?: string; description?: string; group?: string; label?: string };

/** DESIGN.md §1.6 FormDialog: one commitment the public page shows as a card. */
function EditCommitmentDialog({ commitment, busy, error, onClose, onSubmit }: {
  /** Null adds a new commitment at the end. */
  commitment: TrustCenterCommitment | null;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (commitment: TrustCenterCommitment) => void;
}) {
  const { t } = useTranslation("trust-center");
  const [title, setTitle] = useState(commitment?.title ?? "");
  const [description, setDescription] = useState(commitment?.description ?? "");
  const [group, setGroup] = useState(commitment?.group ?? "");
  const [label, setLabel] = useState(commitment?.label ?? "");
  const [icon, setIcon] = useState<CommitmentIcon>(commitment?.icon ?? "shield");
  const [problems, setProblems] = useState<Problems>({});

  /** What is wrong with an optional one-line field, if anything. */
  function lineProblem(value: string, max: number) {
    if (/[\r\n]/.test(value)) return t("commitment.oneLine");
    return [...value].length > max ? t("validation.max", { max: formatCount(max) }) : undefined;
  }

  function submit() {
    if (busy) return;
    const next: Problems = {};
    const name = title.trim();
    const body = description.trim();
    if (!name) next.title = t("commitment.missingName");
    else if (/[\r\n]/.test(name)) next.title = t("commitment.line");
    else if ([...name].length > TRUST_CENTER_COMMITMENT_TITLE_MAX_CHARS) {
      next.title = t("validation.max", { max: formatCount(TRUST_CENTER_COMMITMENT_TITLE_MAX_CHARS) });
    }
    if (!body) next.description = t("commitment.missingDescription");
    else if ([...body].length > TRUST_CENTER_COMMITMENT_DESCRIPTION_MAX_CHARS) {
      next.description = t("validation.max", { max: formatCount(TRUST_CENTER_COMMITMENT_DESCRIPTION_MAX_CHARS) });
    }
    next.group = lineProblem(group.trim(), TRUST_CENTER_COMMITMENT_GROUP_MAX_CHARS);
    next.label = lineProblem(label.trim(), TRUST_CENTER_COMMITMENT_LABEL_MAX_CHARS);
    setProblems(next);
    if (next.title || next.description || next.group || next.label) return;
    onSubmit({ title: name, description: body, group: group.trim() || null, label: label.trim() || null, icon });
  }

  return (
    <FormDialog
      isOpen
      title={commitment ? t("commitment.edit") : t("commitment.add")}
      subtitle={t("visible")}
      submitLabel={commitment ? t("commitment.save") : t("commitment.add")}
      cancelLabel={t("cancel")}
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <TextInput
        label={t("commitment.name")}
        labelTooltip={t("commitment.nameHint")}
        value={title}
        isDisabled={busy}
        onChange={(value) => {
          setTitle(value);
          if (problems.title) setProblems((current) => ({ ...current, title: undefined }));
        }}
        status={problems.title ? { type: "error", message: problems.title } : undefined}
      />
      <TextArea
        label={t("commitment.description")}
        value={description}
        rows={3}
        maxLength={TRUST_CENTER_COMMITMENT_DESCRIPTION_MAX_CHARS}
        isDisabled={busy}
        onChange={(value) => {
          setDescription(value);
          if (problems.description) setProblems((current) => ({ ...current, description: undefined }));
        }}
        status={problems.description ? { type: "error", message: problems.description } : undefined}
      />
      <TextInput
        label={t("commitment.group")}
        labelTooltip={t("commitment.groupHint")}
        isOptional
        value={group}
        isDisabled={busy}
        onChange={(value) => {
          setGroup(value);
          if (problems.group) setProblems((current) => ({ ...current, group: undefined }));
        }}
        status={problems.group ? { type: "error", message: problems.group } : undefined}
      />
      <TextInput
        label={t("commitment.label")}
        labelTooltip={t("commitment.labelHint")}
        isOptional
        value={label}
        isDisabled={busy}
        onChange={(value) => {
          setLabel(value);
          if (problems.label) setProblems((current) => ({ ...current, label: undefined }));
        }}
        status={problems.label ? { type: "error", message: problems.label } : undefined}
      />
      <Selector
        label={t("commitment.icon")}
        options={COMMITMENT_ICON_NAMES.map((value) => {
          const Icon = COMMITMENT_ICONS[value];
          return { value, label: t(`commitment.icons.${value}`), icon: <Icon size={16} aria-hidden /> };
        })}
        value={icon}
        onChange={(value) => setIcon((value as CommitmentIcon | null) ?? "shield")}
        isDisabled={busy}
      />
    </FormDialog>
  );
}

/**
 * DESIGN.md pattern 18 (Region with rows): the security commitments the organisation states on its public page.
 * Each save works its change out on the list as saved now; order and removal live in each row's menu, as for the
 * questions and answers.
 */
export function CommitmentsRegion({ commitments, busy, onSave }: {
  commitments: readonly TrustCenterCommitment[];
  busy: boolean;
  /**
   * Saves the list `change` makes of the one saved now, or of nothing when the entry it is about is gone. Resolves to
   * the failure to show, "" when the session changed, or null when saved.
   */
  onSave: (
    change: (commitments: readonly TrustCenterCommitment[]) => TrustCenterCommitment[] | undefined,
    done: string,
  ) => Promise<{ message: string; changed?: true } | null>;
}) {
  const { t } = useTranslation("trust-center");
  /** The commitment being edited as it was when the form opened, or "new" for one being added. */
  const [editing, setEditing] = useState<ListedItem<TrustCenterCommitment> | "new">();
  const [removing, setRemoving] = useState<ListedItem<TrustCenterCommitment>>();
  const [error, setError] = useState("");
  const toast = useActionToast();

  function open(listed: ListedItem<TrustCenterCommitment> | "new") {
    setError("");
    setEditing(listed);
  }

  async function save(commitment: TrustCenterCommitment) {
    if (editing === undefined) return;
    const failure = await onSave(
      (saved) => (editing === "new" ? [...saved, commitment] : withItem(saved, editing, commitment)),
      editing === "new" ? t("commitment.added") : t("commitment.saved"),
    );
    if (failure?.changed) {
      // What was typed stays, and saving again adds it as a new entry.
      setEditing("new");
      setError(t("failure.itemGone"));
    } else if (failure?.message) setError(failure.message);
    // "" means the save was refused: the dialog closes, unless it holds the refusal with what was typed.
    else if (failure) stopUnlessDeferred(() => setEditing(undefined));
    else setEditing(undefined);
  }

  const isFull = commitments.length >= TRUST_CENTER_COMMITMENT_MAX;

  async function move(listed: ListedItem<TrustCenterCommitment>, by: -1 | 1) {
    const failure = await onSave((saved) => withItemMoved(saved, listed, by), t("feedback.order"));
    if (failure?.message) toast.failed(failure.message, failure.changed ? undefined : { retry: () => void move(listed, by) });
  }

  async function remove() {
    if (removing === undefined) return;
    const failure = await onSave((saved) => withItem(saved, removing, undefined), t("commitment.removed"));
    if (failure?.changed) {
      setRemoving(undefined);
      toast.failed(failure.message);
    } else if (failure?.message) setError(failure.message);
    else setRemoving(undefined);
  }

  return (
    <>
      <Region
        title={t("commitment.title")}
        actions={(
          <Button
            label={t("commitment.add")}
            variant="secondary"
            isDisabled={busy || isFull}
            tooltip={isFull ? t("commitment.full", { max: formatCount(TRUST_CENTER_COMMITMENT_MAX) }) : undefined}
            onClick={() => open("new")}
          />
        )}
      >
        {commitments.length > 0 ? (
          <Rows aria-label={t("commitment.public")}>
            {commitments.map((commitment, index, all) => (
              <ListRow
                key={`${index}:${commitment.title}`}
                title={<bdi>{commitment.title}</bdi>}
                body={(
                  <Text color="secondary" maxLines={PREVIEW_LINES}>
                    {commitment.group && <><bdi>{commitment.group}</bdi>{" · "}</>}
                    <bdi>{commitment.description}</bdi>
                  </Text>
                )}
                onActivate={() => open({ item: commitment, at: index })}
                activateLabel={t("commitment.editItem", { title: commitment.title })}
                menu={(
                  <MoreMenu
                    alignment="end"
                    label={t("commitment.actions", { title: commitment.title })}
                    items={[
                      { label: t("edit"), onClick: () => open({ item: commitment, at: index }) },
                      ...(index > 0 ? [{ label: t("faq.up"), onClick: () => void move({ item: commitment, at: index }, -1) }] : []),
                      ...(index < all.length - 1 ? [{ label: t("faq.down"), onClick: () => void move({ item: commitment, at: index }, 1) }] : []),
                      { label: t("remove"), variant: "destructive" as const, onClick: () => { setError(""); setRemoving({ item: commitment, at: index }); } },
                    ]}
                  />
                )}
              />
            ))}
          </Rows>
        ) : <EmptyState variant="first-use" hint={t("commitment.emptyHint")}>{t("commitment.empty")}</EmptyState>}
      </Region>

      <OverlayPresence value={editing ?? null}>
        {(edited) => (
          <EditCommitmentDialog
            commitment={edited === "new" ? null : edited.item}
            busy={busy}
            error={error}
            onClose={() => { if (!busy) { setEditing(undefined); setError(""); } }}
            onSubmit={(commitment) => void save(commitment)}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={removing?.item ?? null}>
        {(commitment) => (
          <ConfirmDialog
            isOpen
            onClose={() => { if (!busy) { setRemoving(undefined); setError(""); } }}
            title={t("commitment.remove")}
            description={t("commitment.removeHint", { title: commitment.title })}
            error={error || undefined}
            actionLabel={error ? t("retry") : t("commitment.removeAction")}
            cancelLabel={t("cancel")}
            actionVariant="destructive"
            isBusy={busy}
            onConfirm={() => void remove()}
          />
        )}
      </OverlayPresence>
    </>
  );
}
