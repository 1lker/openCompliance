import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { HomeCard, InlineFacts, RowSummary } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { DueText } from "../ui/status/DueText";
import { ComputerStatementDrawer } from "./ComputerStatementDrawer";
import type { OwnComputer } from "./computerStatements";
import { platformLabels } from "./deviceSettings";
import { EarlierAnswers, openAnswers, StatedAnswersMark } from "./statedSettings";

/**
 * What the signed-in person last stated about their own computer, on My work. While the request to renew it waits in
 * the list above (`isRequested`), the row there holds the date and opens the form. The card is narrow at every width, so the mark and the date stand
 * among the facts instead of beside them.
 */
export function OwnComputerCard({ access, own, isRequested, onSaved, onAccessError }: {
  access: WorkspaceAccess;
  own: OwnComputer | null | undefined;
  isRequested: boolean;
  onSaved: (message: string) => void;
  onAccessError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const [isEditing, setEditing] = useState(false);
  const statement = own?.statement;
  if (!own || !statement) return null;
  const canUpdate = own.asked && !isRequested;
  return (
    <HomeCard
      title={t("ownComputer.title")}
      actions={canUpdate ? <Button label={t("ownComputer.update")} variant="secondary" onClick={() => setEditing(true)} /> : undefined}
    >
      <RowSummary
        wrapFacts
        title={platformLabels[statement.platform]}
        meta={<InlineFacts items={[
          <StatedAnswersMark key="answers" statement={statement} />,
          <Trans key="stated" ns="people" i18nKey="ownComputer.youStatedOn" components={{ date: <DateText value={statement.statedAt} /> }} />,
          ...openAnswers(statement),
          canUpdate && statement.current ? <DueText key="renew" date={statement.renewOn} state="none" prefix={t("ownComputer.renewBy")} size="supporting" /> : null,
        ]} />}
      />
      <EarlierAnswers statements={own.earlier} />
      <OverlayPresence value={isEditing || null}>
        {() => (
          <ComputerStatementDrawer
            access={access}
            onClose={() => setEditing(false)}
            onAccessError={onAccessError}
            onSaved={(message) => {
              setEditing(false);
              onSaved(message);
            }}
          />
        )}
      </OverlayPresence>
    </HomeCard>
  );
}
