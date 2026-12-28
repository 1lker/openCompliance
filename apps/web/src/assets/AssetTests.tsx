import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { InlineFacts, ItemLines } from "../ui/layout";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { personName } from "../ui/Person";
import { reachesSection } from "../workspace-session/capabilities";
import { useAssetWrite } from "./AssetFields";
import { decideAssetTests, type Asset, type AssetDetail } from "./transport";

type LeftOut = NonNullable<NonNullable<AssetDetail["tests"]>["leftOut"]>;

/** What leaving out means for the AWS services some of whose tests still judge the asset. */
const consequences: Record<string, "assetTests.consequenceBucket" | "assetTests.consequenceCompute" | undefined> = {
  S3: "assetTests.consequenceBucket",
  EC2: "assetTests.consequenceCompute",
  EKS: "assetTests.consequenceCompute",
  Lambda: "assetTests.consequenceCompute",
};

/** Whether the asset can be left out of the tests here and now: its source still lists it, and nobody has left it out yet. */
export function canLeaveOut(access: WorkspaceAccess, { asset, tests }: AssetDetail): boolean {
  return Boolean(tests) && !tests?.leftOut && asset.state === "active" && reachesSection(access, "decideAssetTests");
}

/** Whether the asset is left out now and this member may have it tested again. */
export function canTestAgain(access: WorkspaceAccess, { tests }: AssetDetail): boolean {
  return Boolean(tests?.leftOut) && reachesSection(access, "decideAssetTests");
}

/** That the asset is left out of the tests, with who decided it and when. The reason stands with the decision in its history. */
export function TestsFact({ leftOut }: { leftOut: LeftOut }) {
  const { t } = useTranslation("incidents-actions-registers");
  return (
    <ItemLines
      lead={<Text>{t("assetTests.leftOutFact")}</Text>}
      supporting={<InlineFacts items={[personName(leftOut.decidedBy), <DateText key="at" value={leftOut.decidedAt} />]} />}
    />
  );
}

/** Leaves the asset out of the tests with a reason, or, with `testsAgain`, takes that back. */
export function AssetTestsDialog({ asset, access, testsAgain, onClose, onSaved, onStale, onAccessChange }: {
  asset: Asset;
  access: WorkspaceAccess;
  testsAgain: boolean;
  onClose: () => void;
  onSaved: (detail: AssetDetail, message: string) => void;
  onStale: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [reason, setReason] = useState("");
  const [isMissing, setMissing] = useState(false);
  const write = useAssetWrite(onAccessChange, { kind: "tests", onStale });
  const save = () => void write.run(
    (_requestId, signal) => decideAssetTests(access, asset, testsAgain ? null : reason.trim(), signal),
    (detail) => onSaved(detail, t(testsAgain ? "assetTests.savedAgain" : "assetTests.saved", { name: detail.asset.name })),
  );
  if (testsAgain) {
    return (
      <ConfirmDialog
        cancelLabel={t("cancel")}
        isOpen
        onClose={onClose}
        title={t("assetTests.againTitle", { name: asset.name })}
        description={t("assetTests.againBody")}
        actionLabel={t("assetTests.testAgain")}
        actionVariant="primary"
        isBusy={write.busy}
        error={write.error || undefined}
        onConfirm={save}
      />
    );
  }
  return (
    <ReasonDialog
      title={t("assetTests.leaveOut")}
      subtitle={asset.name}
      consequence={t(consequences[asset.details?.service ?? ""] ?? "assetTests.consequence")}
      reasonLabel={t("assetTests.reason")}
      reasonPlaceholder={t("assetTests.placeholder")}
      reasonValue={reason}
      onReasonChange={setReason}
      reasonError={isMissing && !reason.trim() ? t("assetTests.reasonMissing") : undefined}
      onMissing={reason.trim() ? undefined : () => setMissing(true)}
      actionLabel={t("assetTests.leaveOut")}
      actionVariant="primary"
      isSubmitting={write.busy}
      error={write.error || undefined}
      onClose={onClose}
      onSubmit={save}
    />
  );
}
