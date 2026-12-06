import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type FormEvent } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Person } from "../ui/Person";
import { meets, sectionRequirements } from "../workspace-session/capabilities";
import {
  changeSetting, MAX_DAYS, originText, stateValueText,
  type ParameterValue, type SettingChange, type TestSetting,
} from "./settings";

/** Whether the member may change a test's settings. Reviewers and other members read them only. */
export function changesSettings(access: WorkspaceAccess): boolean {
  return meets(access, sectionRequirements.changeTestSettings.requires);
}

const DAYS_RULE = `Enter a whole number of days from 0 to ${MAX_DAYS}.`;
const RANGE_RULE = `Enter whole numbers from 0 to ${MAX_DAYS}, the fewest no more than the most.`;

function whole(text: string): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return value <= MAX_DAYS ? value : null;
}

/** The form's text for a value, so a change starts from what is set now. */
function initial(setting: TestSetting) {
  const value = setting.current.state === "operator" || setting.current.state === "default" ? setting.current.value : null;
  return {
    days: value?.kind === "days" ? String(value.days) : "",
    names: value?.kind === "names" ? value.names.join("\n") : "",
    min: value?.kind === "range" ? String(value.min) : "",
    max: value?.kind === "range" ? String(value.max) : "",
    label: value?.kind === "label" ? value.label : "",
  };
}

/** The value the form holds, or the reason it cannot be saved. */
function formValue(setting: TestSetting, form: ReturnType<typeof initial>): ParameterValue | string {
  switch (setting.kind) {
    case "days": {
      const days = whole(form.days);
      return days === null ? DAYS_RULE : { kind: "days", days };
    }
    case "names": {
      const names = form.names.split(/[\n,]/).map((name) => name.trim()).filter((name) => name.length > 0);
      return names.length === 0 ? "Enter at least one name, or choose Confirm none in the setting's menu." : { kind: "names", names };
    }
    case "range": {
      const min = whole(form.min);
      const max = whole(form.max);
      return min === null || max === null || min > max ? RANGE_RULE : { kind: "range", min, max };
    }
    case "label": {
      const label = form.label.trim();
      return label.length === 0 ? "Enter a label." : { kind: "label", label };
    }
  }
}

/** The one fact of a setting, changed in a dialog (DESIGN.md 1.6, single facts). */
function SettingDialog({ setting, busy, error, onSave, onClose }: {
  setting: TestSetting;
  busy: boolean;
  error: string;
  onSave: (value: ParameterValue) => void;
  onClose: () => void;
}) {
  const [form, setForm] = useState(() => initial(setting));
  const value = formValue(setting, form);
  const valid = typeof value !== "string";
  const close = () => { if (!busy) onClose(); };
  const edit = (field: keyof typeof form) => (text: string) => setForm((previous) => ({ ...previous, [field]: text }));

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (valid && !busy) onSave(value);
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form">
      <form noValidate onSubmit={submit}>
        <Layout
          header={<DialogHeader title={`Change ${setting.label.toLowerCase()}`} subtitle={setting.description}
            onOpenChange={(open) => { if (!open) close(); }} />}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {error && <Banner status="error" role="alert" title={error} />}
                {setting.kind === "days" && (
                  <TextInput label="Days" type="text" inputMode="numeric" description={DAYS_RULE}
                    value={form.days} onChange={edit("days")} isDisabled={busy} width="100%" />
                )}
                {setting.kind === "names" && (
                  <TextArea label={setting.label} description={`One ${setting.nameHint} per line.`}
                    value={form.names} onChange={edit("names")} isDisabled={busy} />
                )}
                {setting.kind === "range" && (
                  <>
                    <TextInput label="Fewest" type="text" inputMode="numeric" value={form.min} onChange={edit("min")}
                      isDisabled={busy} width="100%" />
                    <TextInput label="Most" type="text" inputMode="numeric" description={RANGE_RULE} value={form.max}
                      onChange={edit("max")} isDisabled={busy} width="100%" />
                  </>
                )}
                {setting.kind === "label" && (
                  <TextInput label="Label" type="text" value={form.label} onChange={edit("label")} isDisabled={busy} width="100%" />
                )}
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <VStack gap={2}>
                {!valid && <Text type="supporting" role="status">{value}</Text>}
                <Text type="supporting" color="secondary">The next run judges with the new value; earlier results keep theirs.</Text>
                <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                  <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
                  <Button type="submit" label="Save setting" variant="primary" isLoading={busy} isDisabled={!valid || busy} />
                </HStack>
              </VStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}

/** Where the value comes from, and for an operator's value who set it and when. */
function Origin({ setting }: { setting: TestSetting }) {
  const { current, setBy, setAt } = setting;
  return (
    <VStack gap={1}>
      <Text type="supporting" color="secondary">{originText(current)}</Text>
      {(current.state === "operator" || current.state === "none") && setBy && (
        <Person person={setBy} inline secondary={setAt ? <DateText value={setAt} /> : undefined} />
      )}
    </VStack>
  );
}

/**
 * The Settings section of a test's page: each parameter the test judges with, its value and where
 * the value comes from. A member holding `test_settings` changes one through the row's menu; every
 * other member reads them.
 */
export function TestSettingsSection({ access, ruleId, settings, narrow, onChanged, onAccessChange }: {
  access: WorkspaceAccess;
  ruleId: string;
  settings: TestSetting[];
  narrow: boolean;
  onChanged: (settings: TestSetting[]) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const changes = changesSettings(access);
  const [editing, setEditing] = useState<TestSetting | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function apply(setting: TestSetting, change: SettingChange, done: string) {
    setBusy(true);
    setError("");
    try {
      onChanged(await changeSetting(access, ruleId, setting.key, change));
      setEditing(null);
      toast.done(done);
    } catch (failure) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        setEditing(null);
        onAccessChange(failure);
        return;
      }
      const message = failure instanceof ApiError && failure.status === 400
        ? "This value does not fit the setting."
        : "Could not save the setting.";
      if (editing) setError(message);
      else toast.failed(message, { retry: () => void apply(setting, change, done) });
    } finally {
      setBusy(false);
    }
  }

  function items(setting: TestSetting): DropdownMenuOption[] {
    const options: DropdownMenuOption[] = [{
      label: `Change ${setting.label.toLowerCase()}`,
      isDisabled: busy,
      onClick: () => { toast.clearFailures(); setError(""); setEditing(setting); },
    }];
    if (setting.kind === "names" && setting.current.state !== "none") {
      options.push({
        label: "Confirm none",
        isDisabled: busy,
        onClick: () => void apply(setting, { state: "none" }, `${setting.label} set to none`),
      });
    }
    if (setting.current.state === "operator" || setting.current.state === "none") {
      options.push({
        label: setting.default ? "Use the default" : "Clear setting",
        isDisabled: busy,
        onClick: () => void apply(setting, { state: "cleared" },
          setting.default ? `${setting.label} returned to the default` : `${setting.label} cleared`),
      });
    }
    return options;
  }

  const valueCell = (setting: TestSetting) => (
    <VStack gap={1}>
      <Text type="body">{stateValueText(setting.current)}</Text>
      <Origin setting={setting} />
    </VStack>
  );
  const settingCell = (setting: TestSetting) => (
    <VStack gap={1}>
      <Text type="body">{setting.label}</Text>
      <Text type="supporting" color="secondary">{setting.description}</Text>
      {narrow && valueCell(setting)}
    </VStack>
  );
  const actionsCell = (setting: TestSetting) => (
    <HStack justify="end"><MoreMenu label={`More actions for ${setting.label.toLowerCase()}`} items={items(setting)} /></HStack>
  );

  return (
    <VStack as="section" gap={3} aria-labelledby="test-settings-heading">
      <VStack gap={1}>
        <Heading level={3} id="test-settings-heading">Settings</Heading>
        <Text type="supporting" color="secondary">
          {changes
            ? "The values this test judges with. A change applies from the next run, and Activity records it."
            : "The values this test judges with. Only an administrator or a compliance manager changes them."}
        </Text>
      </VStack>
      <Table
        data={settings}
        idKey="key"
        columns={[
          { key: "label", header: "Setting", renderCell: settingCell },
          ...(narrow ? [] : [{ key: "value", header: "Value", renderCell: valueCell }]),
          ...(changes ? [{ key: "actions", header: "Actions", width: pixel(72), renderCell: actionsCell }] : []),
        ]}
      />
      {editing && (
        <SettingDialog setting={editing} busy={busy} error={error}
          onSave={(value) => void apply(editing, { state: "operator", value }, `${editing.label} saved`)}
          onClose={() => setEditing(null)} />
      )}
    </VStack>
  );
}
