import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type FormEvent } from "react";
import { isInterval, MAX_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";

const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;

/** A connector schedule's interval, as its facts strip shows it. */
export function intervalText(hours: number): string {
  return hours === 1 ? "Every hour" : `Every ${hours} hours`;
}

/** The one field of a connector's schedule: how often a scheduled run reads its source (DESIGN.md 1.6, single facts). */
export default function ScheduleDialog({ enabled, intervalHours, busy, error, onSave, onClose, subtitle }: {
  /** Whether the schedule is on now: it is edited when on, and enabled when off. */
  enabled: boolean;
  intervalHours: number;
  busy: boolean;
  error: string;
  onSave: (intervalHours: number) => void;
  onClose: () => void;
  /** What a scheduled run reads, at which interval, and until when. */
  subtitle: string;
}) {
  const [interval, setInterval] = useState(String(intervalHours));
  const hours = Number(interval.trim());
  const valid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);
  const title = enabled ? "Edit schedule" : "Enable schedule";
  const close = () => { if (!busy) onClose(); };

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (valid && !busy) onSave(hours);
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form">
      <form noValidate onSubmit={submit}>
        <Layout
          header={(
            <DialogHeader title={title}
              subtitle={subtitle}
              onOpenChange={(open) => { if (!open) close(); }} />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {error && <Banner status="error" role="alert" title={error} />}
                <TextInput label="Interval (hours)" type="text" inputMode="numeric" description={INTERVAL_RULE}
                  value={interval} onChange={setInterval} isDisabled={busy} width="100%" />
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <VStack gap={2}>
                {!valid && <Text type="supporting" role="status">{INTERVAL_RULE}</Text>}
                <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                  <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
                  <Button type="submit" label={enabled ? "Save schedule" : "Enable schedule"} variant="primary"
                    isLoading={busy} isDisabled={!valid || busy} />
                </HStack>
              </VStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}
