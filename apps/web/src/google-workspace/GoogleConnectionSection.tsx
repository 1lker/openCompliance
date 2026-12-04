import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useState } from "react";
import ScheduleDrawer, { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import type { GoogleConnectionAction, GoogleWorkspaceStatus } from "./types";

function ScopeList({ scopes }: { scopes: readonly string[] }) {
  return (
    <List density="compact" edge="flush">
      {scopes.map((scope) => (
        <ListItem key={scope} label={<Code>{scope}</Code>} />
      ))}
    </List>
  );
}

export default function GoogleConnectionSection({
  status,
  canConnect,
  action,
  onConnect,
  onSaveSchedule,
  onDisableSchedule,
  onDisconnect,
}: {
  status: GoogleWorkspaceStatus;
  canConnect: boolean;
  action: GoogleConnectionAction | null;
  onConnect: () => void;
  onSaveSchedule: (intervalHours: number) => Promise<string | null>;
  onDisableSchedule: (intervalHours: number) => void;
  onDisconnect: () => Promise<string | null>;
}) {
  const headingId = useId();
  const scheduleHeadingId = useId();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const { grant, schedule } = status;
  const unattended = status.unattended === "available";
  const enabled = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const busy = action !== null;

  async function saveSchedule(hours: number) {
    setScheduleError("");
    const failure = await onSaveSchedule(hours);
    if (failure) setScheduleError(failure);
    else setEditingSchedule(false);
  }

  async function disconnect() {
    setDisconnectError("");
    const failure = await onDisconnect();
    if (failure) setDisconnectError(failure);
    else setConfirmingDisconnect(false);
  }

  return (
    <VStack as="section" aria-labelledby={headingId} gap={4} className="gws-surface gws-surface-padded">
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <VStack gap={1}>
          <Heading level={2} id={headingId}>
            Google access
          </Heading>
          <Text as="p" color="secondary">
            {unattended
              ? "Open Compliance keeps an encrypted refresh token from an operator's consent so scheduled collections run without a browser. The token is never shown, logged or exported."
              : "Each collection needs an operator to approve read-only access in Google. Open Compliance keeps no Google token."}
          </Text>
        </VStack>
        {canConnect && (
          <HStack gap={2} wrap="wrap">
            <Button
              label={grant ? "Reconnect" : "Connect"}
              variant="secondary"
              isDisabled={busy}
              onClick={onConnect}
            />
            {grant && (
              <Button
                label="Disconnect"
                variant="secondary"
                isLoading={action === "disconnect"}
                isDisabled={busy}
                onClick={() => {
                  setDisconnectError("");
                  setConfirmingDisconnect(true);
                }}
              />
            )}
          </HStack>
        )}
      </HStack>

      {grant && status.missingScopes.length > 0 && (
        <Banner
          status="warning"
          title="Google did not grant every requested scope"
          description={
            <VStack gap={1}>
              <Text as="p">
                Coverage stays partial and the check cannot pass until an operator reconnects and grants:
              </Text>
              <ScopeList scopes={status.missingScopes} />
            </VStack>
          }
        />
      )}

      <MetadataList columns="multi" label={{ position: "top" }}>
        <MetadataListItem label="Stored access">
          {grant ? (
            <Person
              person={grant.consentedBy}
              secondary={
                <>
                  Consented <DateText value={grant.consentedAt} withTime />
                </>
              }
            />
          ) : (
            <Text as="span">No token stored</Text>
          )}
        </MetadataListItem>
        <MetadataListItem label="Scopes granted">
          {grant ? <ScopeList scopes={grant.grantedScopes} /> : <Text as="span">None</Text>}
        </MetadataListItem>
      </MetadataList>

      {unattended && (
        <VStack as="section" aria-labelledby={scheduleHeadingId} gap={2}>
          <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
            <Heading level={3} id={scheduleHeadingId}>
              Schedule
            </Heading>
            {canConnect && grant && (
              <HStack gap={2} wrap="wrap">
                <Button
                  label={enabled ? "Edit schedule" : "Enable schedule"}
                  variant="secondary"
                  isDisabled={busy}
                  onClick={() => {
                    setScheduleError("");
                    setEditingSchedule(true);
                  }}
                />
                {enabled && (
                  <Button
                    label="Disable schedule"
                    variant="secondary"
                    isLoading={action === "disable_schedule"}
                    isDisabled={busy}
                    onClick={() => onDisableSchedule(intervalHours)}
                  />
                )}
              </HStack>
            )}
          </HStack>
          <MetadataList columns="multi" label={{ position: "top" }}>
            <MetadataListItem label="Schedule">
              <Text as="span">{enabled ? `Every ${intervalHours} hours` : "Disabled"}</Text>
            </MetadataListItem>
            {enabled && schedule?.nextRunAt && (
              <MetadataListItem label="Next run">
                <DateText value={schedule.nextRunAt} withTime />
              </MetadataListItem>
            )}
          </MetadataList>
          {!grant && (
            <Text as="p" type="supporting" color="secondary">
              Connect Google Workspace to schedule collections.
            </Text>
          )}
        </VStack>
      )}

      <ScheduleDrawer
        isOpen={editingSchedule}
        enabled={enabled}
        intervalHours={intervalHours}
        busy={action === "schedule"}
        error={scheduleError}
        subtitle="Scheduled runs collect with the stored refresh token, without a browser."
        onSave={(hours) => void saveSchedule(hours)}
        onClose={() => setEditingSchedule(false)}
      />

      {confirmingDisconnect && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => {
            if (!open && action !== "disconnect") setConfirmingDisconnect(false);
          }}
          title="Disconnect Google Workspace?"
          description={[
            disconnectError,
            "Open Compliance revokes the stored token at Google, deletes it and stops the schedule. Earlier collections and checks stay.",
          ]
            .filter(Boolean)
            .join(" ")}
          actionLabel="Disconnect"
          isActionLoading={action === "disconnect"}
          onAction={() => void disconnect()}
        />
      )}
    </VStack>
  );
}
