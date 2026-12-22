import { Check, CircleAlert, type LucideIcon, Monitor, Moon, Sun } from "lucide-react";
import { type ReactNode, useEffect, useId } from "react";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { changeSettings, useSaveStatus } from "@/features/settings/change-settings";
import { NumberSetting } from "@/features/settings/NumberSetting";
import { ThirdPartyLicenses } from "@/features/settings/ThirdPartyLicenses";
import { VaultKeyRows } from "@/features/settings/VaultKeyRows";
import type { GeneratorOptions, Theme } from "@/lib/contract";
import { useSession } from "@/state/session";

const themes: { value: Theme; label: string; icon: LucideIcon }[] = [
  { value: "system", label: "System", icon: Monitor },
  { value: "light", label: "Light", icon: Sun },
  { value: "dark", label: "Dark", icon: Moon },
];

type CharacterClass = Exclude<keyof GeneratorOptions, "length">;
const classes: { key: CharacterClass; label: string }[] = [
  { key: "lowercase", label: "Lowercase a–z" },
  { key: "uppercase", label: "Uppercase A–Z" },
  { key: "digits", label: "Digits 0–9" },
  { key: "symbols", label: "Symbols" },
];

export function SettingsPage() {
  const id = useId();
  const settings = useSession((state) => state.settings);
  const info = useSession((state) => state.info);
  // An old success is no longer news. A failure stays until the next change.
  useEffect(() => {
    if (useSaveStatus.getState().state === "saved") useSaveStatus.setState({ state: "idle", text: "" });
  }, []);
  if (!settings) return null;
  const { generator } = settings;
  const enabled = classes.filter(({ key }) => generator[key]);

  return (
    <section aria-labelledby={`${id}-title`} className="@container mx-auto w-full max-w-4xl px-6 pb-10">
      <header className="sticky top-0 z-10 -mx-2 flex min-h-16 flex-wrap items-center justify-between gap-x-6 gap-y-1 border-b bg-background px-2 py-3">
        <h1 id={`${id}-title`} className="font-semibold text-2xl tracking-tight">
          Settings
        </h1>
        <SaveStatus />
      </header>

      <Group title="Appearance">
        <fieldset className="flex flex-wrap items-center justify-between gap-x-8 gap-y-3 px-5 py-4">
          <legend className="float-left font-medium">Theme</legend>
          <div className="flex rounded-md border border-input p-0.5">
            {themes.map(({ value, label, icon: Icon }) => (
              <label
                key={value}
                className="flex h-7 items-center gap-1.5 rounded-[5px] px-3 text-muted-foreground transition-colors hover:text-foreground has-checked:bg-accent has-checked:font-medium has-checked:text-accent-foreground has-focus-visible:ring-2 has-focus-visible:ring-ring"
              >
                <input
                  type="radio"
                  name={`${id}-theme`}
                  value={value}
                  checked={settings.theme === value}
                  onChange={() => changeSettings("Theme", { theme: value })}
                  className="sr-only"
                />
                <Icon aria-hidden className="size-3.5" />
                {label}
              </label>
            ))}
          </div>
        </fieldset>
      </Group>

      <Group title="Locking and privacy">
        <Row
          id={`${id}-lock`}
          label="Lock when idle"
          description="Locks after this long without activity in LorexisVault. Sleep counts as idle time."
        >
          <NumberSetting
            id={`${id}-lock`}
            label="Lock when idle"
            unit="minutes"
            value={settings.autoLockMinutes}
            min={1}
            max={120}
            step={1}
            onChange={(autoLockMinutes) => changeSettings("Lock when idle", { autoLockMinutes })}
          />
        </Row>
        <Row
          id={`${id}-minimize`}
          label="Lock when minimized"
          description="Locks as soon as the window is minimized. Linux desktops that use Wayland do not report this, so rely on the time limit there."
        >
          <Switch
            id={`${id}-minimize`}
            aria-describedby={`${id}-minimize-description`}
            checked={settings.lockOnMinimize}
            onCheckedChange={(lockOnMinimize) => changeSettings("Lock when minimized", { lockOnMinimize })}
          />
        </Row>
        <Row
          id={`${id}-clipboard`}
          label="Clear the clipboard"
          description="Removes a value copied from the vault after this long, if it is still on the clipboard. Other programs can read it until then."
        >
          <NumberSetting
            id={`${id}-clipboard`}
            label="Clear the clipboard"
            unit="seconds"
            value={settings.clipboardSeconds}
            min={10}
            max={300}
            step={5}
            onChange={(clipboardSeconds) => changeSettings("Clear the clipboard", { clipboardSeconds })}
          />
        </Row>
        <Row
          id={`${id}-capture`}
          label="Hide the window from screen capture"
          description="Asks the system to leave this window out of screenshots and screen sharing. Support varies by system and capture tool, and Linux has none."
        >
          <Switch
            id={`${id}-capture`}
            aria-describedby={`${id}-capture-description`}
            checked={settings.hideFromCapture}
            onCheckedChange={(hideFromCapture) =>
              changeSettings("Hide the window from screen capture", { hideFromCapture })
            }
          />
        </Row>
      </Group>

      <Group title="Generated passwords">
        <Row id={`${id}-length`} label="Length" description="What the generator starts with, from 8 to 128.">
          <NumberSetting
            id={`${id}-length`}
            label="Length"
            unit="chars"
            value={generator.length}
            min={8}
            max={128}
            step={1}
            onChange={(length) => changeSettings("Length", { generator: { length } })}
          />
        </Row>
        <fieldset className="px-5 py-4">
          <legend className="float-left font-medium">Characters</legend>
          <p id={`${id}-classes`} className="clear-both pt-1 text-muted-foreground leading-relaxed">
            At least one kind stays on.
          </p>
          <div className="mt-3 flex flex-wrap gap-x-7 gap-y-3">
            {classes.map(({ key, label }) => (
              <div key={key} className="flex items-center gap-2.5">
                <Checkbox
                  id={`${id}-${key}`}
                  aria-describedby={`${id}-classes`}
                  checked={generator[key]}
                  disabled={enabled.length === 1 && generator[key]}
                  onCheckedChange={(checked) =>
                    changeSettings("Characters", { generator: { [key]: checked === true } })
                  }
                />
                <Label htmlFor={`${id}-${key}`} className="font-normal">
                  {label}
                </Label>
              </div>
            ))}
          </div>
        </fieldset>
      </Group>

      <Group title="Passphrase and key">
        <VaultKeyRows />
      </Group>

      <Group title="About">
        <dl className="divide-y [&>div]:flex [&>div]:flex-wrap [&>div]:gap-x-6 [&>div]:gap-y-1 [&>div]:px-5 [&>div]:py-3.5 [&_dd]:min-w-56 [&_dd]:flex-1 [&_dd]:leading-relaxed [&_dt]:w-28 [&_dt]:text-muted-foreground [&_dt]:leading-relaxed">
          <div>
            <dt>Version</dt>
            <dd className="selectable tabular-nums">LorexisVault {info?.version ?? "unknown"}</dd>
          </div>
          {info?.experimental && (
            <div>
              <dt>Status</dt>
              <dd>
                <span className="font-medium text-warning">Experimental.</span> It has not had an independent
                security audit. Keep another copy of anything important.
              </dd>
            </div>
          )}
          <div>
            <dt>Network</dt>
            <dd>LorexisVault makes no network connections of its own and does not check for updates.</dd>
          </div>
          <div>
            <dt>License</dt>
            <dd>Apache-2.0</dd>
          </div>
          <div>
            <dt>Included work</dt>
            <dd>
              <ThirdPartyLicenses />
            </dd>
          </div>
        </dl>
      </Group>
    </section>
  );
}

function SaveStatus() {
  const { state, text } = useSaveStatus();
  return (
    <>
      <p role="status" className="flex items-center gap-1.5 text-emerald">
        {state === "saved" && <Check aria-hidden className="size-4" />}
        {state === "saved" && text}
        {state === "saving" && <span className="text-muted-foreground">{text}</span>}
      </p>
      <div role="alert" className="basis-full empty:hidden">
        {state === "failed" && (
          <p className="flex gap-2 text-destructive leading-snug">
            <CircleAlert aria-hidden className="mt-0.5 size-4 shrink-0" />
            {text}
          </p>
        )}
      </div>
    </>
  );
}

function Group({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <section
      aria-labelledby={id}
      className="grid gap-3 py-6 not-first-of-type:border-t @3xl:grid-cols-[10rem_minmax(0,1fr)] @3xl:gap-8"
    >
      <h2 id={id} className="font-medium @3xl:pt-4">
        {title}
      </h2>
      <div className="divide-y rounded-lg border bg-surface">{children}</div>
    </section>
  );
}

function Row({
  id,
  label,
  description,
  children,
}: {
  /** Id of the control inside. */
  id: string;
  label: string;
  description: string;
  children: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-8 gap-y-3 px-5 py-4">
      <div className="min-w-56 flex-1">
        <Label htmlFor={id}>{label}</Label>
        <p id={`${id}-description`} className="mt-1.5 max-w-[58ch] text-muted-foreground leading-relaxed">
          {description}
        </p>
      </div>
      {children}
    </div>
  );
}
