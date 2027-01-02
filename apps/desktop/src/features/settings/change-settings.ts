import { create } from "zustand";
import { api, type GeneratorOptions, type Settings, toAppError } from "@/lib/contract";
import { errorMessage } from "@/lib/messages";
import { useSession } from "@/state/session";

export type SettingsChange = Partial<Omit<Settings, "generator">> & { generator?: Partial<GeneratorOptions> };

/** What the last save did, for the settings page to show and announce. */
export const useSaveStatus = create<{ state: "idle" | "saving" | "saved" | "failed"; text: string }>()(
  () => ({
    state: "idle",
    text: "",
  }),
);

const merge = (settings: Settings, change: SettingsChange): Settings => ({
  ...settings,
  ...change,
  generator: { ...settings.generator, ...change.generator },
});

/** Put back each value of a refused change, unless something newer has replaced it. */
function undo<T extends object>(now: T, change: Partial<T>, before: T, newer: Partial<T> = {}): T {
  const result = { ...now };
  for (const key of Object.keys(change) as (keyof T)[]) {
    if (!(key in newer) && now[key] === change[key]) result[key] = before[key];
  }
  return result;
}

let waiting: { labels: string[]; change: SettingsChange } | null = null;
let running = false;

/**
 * Apply a change at once, then save it. Saves run one at a time and always send
 * the whole latest object, so fast changes cannot overwrite each other. A
 * change that the service refuses is undone without losing newer ones. Lives outside
 * the page, so leaving it does not lose a save. `label` names the setting.
 */
export function changeSettings(label: string, change: SettingsChange): void {
  const { settings, setSettings } = useSession.getState();
  if (!settings) return;
  setSettings(merge(settings, change));
  waiting = {
    labels: [...new Set([...(waiting?.labels ?? []), label])],
    change: {
      ...waiting?.change,
      ...change,
      ...((waiting?.change.generator || change.generator) && {
        generator: { ...waiting?.change.generator, ...change.generator },
      }),
    },
  };
  if (!running) void save(settings);
}

async function save(confirmed: Settings): Promise<void> {
  running = true;
  let failure: string | null = null;
  while (waiting) {
    const { labels, change } = waiting;
    const names = new Intl.ListFormat("en").format(labels);
    waiting = null;
    const sent = useSession.getState().settings;
    if (!sent) break;
    useSaveStatus.setState({ state: "saving", text: "Saving" });
    try {
      confirmed = await api.setSettings(sent);
      if (useSession.getState().settings === sent) useSession.getState().setSettings(confirmed);
      if (!failure) useSaveStatus.setState({ state: "saved", text: `${names} saved` });
    } catch (error) {
      const now = useSession.getState().settings;
      // Typed again: TypeScript cannot see that a change may have arrived meanwhile.
      const newer = (waiting as { change: SettingsChange } | null)?.change;
      if (now) {
        const { generator: options, ...rest } = change;
        const { generator: newerOptions, ...newerRest } = newer ?? {};
        useSession.getState().setSettings({
          ...undo<Omit<Settings, "generator">>(now, rest, confirmed, newerRest),
          generator: undo(now.generator, options ?? {}, confirmed.generator, newerOptions),
        });
      }
      failure = `${names} ${labels.length === 1 ? "was not saved and has" : "were not saved and have"} been changed back. ${errorMessage(toAppError(error), { io: "The settings file could not be written." })}`;
    }
    if (failure) useSaveStatus.setState({ state: "failed", text: failure });
  }
  running = false;
}
