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
/** The interval a schedule that was never set up offers: once a day. */
export const DEFAULT_INTERVAL_HOURS = 24;

export function isInterval(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= MAX_INTERVAL_HOURS;
}

const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;

/** A schedule's interval form, opened from a connector's schedule section. */
export default function ScheduleDrawer({
  isOpen,
  enabled,
  intervalHours,
  busy,
  error,
  subtitle = "Scheduled runs collect from the last complete checkpoint, in UTC.",
  onSave,
  onClose,
}: {
  isOpen: boolean;
  enabled: boolean;
  intervalHours: number;
  busy: boolean;
  error: string;
  /** What a scheduled run collects. */
  subtitle?: string;
  onSave: (intervalHours: number) => void;
  onClose: () => void;
}) {
  const [interval, setInterval] = useState(String(intervalHours));
  const hours = Number(interval.trim());
  const valid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);
  const title = enabled ? "Edit schedule" : "Enable schedule";

  useEffect(() => {
    if (isOpen) setInterval(String(intervalHours));
  }, [isOpen]);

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
              subtitle={subtitle}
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
