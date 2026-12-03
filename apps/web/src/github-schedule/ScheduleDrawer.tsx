import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState, type FormEvent } from "react";
import "./schedule-drawer.css";

export const MAX_INTERVAL_HOURS = 168;

export function isInterval(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= MAX_INTERVAL_HOURS;
}

const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;

/** The schedule's interval form, opened from the GitHub schedule section's action. */
export default function ScheduleDrawer({
  isOpen,
  enabled,
  intervalHours,
  busy,
  error,
  onSave,
  onClose,
}: {
  isOpen: boolean;
  enabled: boolean;
  intervalHours: number;
  busy: boolean;
  error: string;
  onSave: (intervalHours: number) => void;
  onClose: () => void;
}) {
  const [interval, setInterval] = useState(String(intervalHours));
  const hours = Number(interval.trim());
  const valid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);
  const title = enabled ? "Edit schedule" : "Enable schedule";

  useEffect(() => {
    if (isOpen) setInterval(String(intervalHours));
  }, [isOpen]); // eslint-disable-line react-hooks/exhaustive-deps

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (valid && !busy) onSave(hours);
  }

  const close = (open: boolean) => {
    if (!open && !busy) onClose();
  };

  return (
    <Drawer isOpen={isOpen} onOpenChange={close} label={title} purpose="form" experimental={{ isFullWidthOnMobile: true }}>
      <form onSubmit={submit} noValidate className="schedule-drawer-form">
        <Layout
          header={
            <DrawerHeader
              title={title}
              subtitle="Scheduled runs collect from the last complete checkpoint, in UTC."
              onOpenChange={close}
            />
          }
          content={
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {error && <Banner status="error" role="alert" title={error} />}
                <TextInput
                  label="Interval (hours)"
                  type="text"
                  inputMode="numeric"
                  description={INTERVAL_RULE}
                  value={interval}
                  onChange={setInterval}
                  isDisabled={busy}
                  width="100%"
                />
              </FormLayout>
            </LayoutContent>
          }
          footer={
            <LayoutFooter hasDivider>
              <HStack gap={2} wrap="wrap" vAlign="center">
                <Button
                  type="submit"
                  label={enabled ? "Save schedule" : "Enable schedule"}
                  variant="primary"
                  isLoading={busy}
                  isDisabled={!valid || busy}
                />
                <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
                {!valid && <Text type="supporting">{INTERVAL_RULE}</Text>}
              </HStack>
            </LayoutFooter>
          }
        />
      </form>
    </Drawer>
  );
}
