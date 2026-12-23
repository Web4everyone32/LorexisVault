import { type ComponentType, useCallback, useEffect, useState } from "react";
import { ConfirmDialog } from "@/components/common/ConfirmDialog";
import { useMedia } from "@/components/common/use-media";
import { GeneratorPage } from "@/features/generator/GeneratorPage";
import { OverviewPage } from "@/features/overview/OverviewPage";
import { RecoveryPage } from "@/features/recovery/RecoveryPage";
import { SettingsPage } from "@/features/settings/SettingsPage";
import { createVaultStore, useVault, VaultContext } from "@/features/vault/store";
import { VaultPage } from "@/features/vault/VaultPage";
import { useSession } from "@/state/session";
import { NoticeBar } from "./NoticeBar";
import { ShortcutsDialog } from "./ShortcutsDialog";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";
import { useActivity } from "./use-activity";
import { useShortcuts } from "./use-shortcuts";

/** A main landmark that scrolls, for pages that render only their content. */
function scrolling(label: string, Content: ComponentType) {
  return function ScrollingPage() {
    return (
      <main
        aria-label={label}
        className="relative min-h-0 overflow-y-auto [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin]"
      >
        <Content />
      </main>
    );
  };
}

const pages = {
  overview: OverviewPage,
  vault: VaultPage,
  generator: GeneratorPage,
  recovery: scrolling("Backup and recovery", RecoveryPage),
  settings: scrolling("Settings", SettingsPage),
};

function UnsavedChanges() {
  const asking = useVault((state) => state.leaving !== null);
  const answer = useVault((state) => state.answerLeaving);
  return (
    <ConfirmDialog
      open={asking}
      title="Discard your changes?"
      action="Discard changes"
      cancel="Keep editing"
      destructive
      onAnswer={answer}
    >
      What you changed in this entry has not been saved.
    </ConfirmDialog>
  );
}

/**
 * Everything the unlocked vault shows. Its data is in a store created here,
 * so unmounting on lock drops it.
 */
export function Workspace() {
  const [store] = useState(createVaultStore);
  const [help, setHelp] = useState(false);
  const page = useSession((state) => state.page);
  const narrow = useMedia("(max-width: 919px)");
  // What the user chose, until the window crosses the width where the default changes.
  const [chosen, setChosen] = useState<{ narrow: boolean; collapsed: boolean } | null>(null);
  const collapsed = chosen?.narrow === narrow ? chosen.collapsed : narrow;
  const Current = pages[page];

  useEffect(() => store.getState().start(), [store]);
  useActivity();
  useShortcuts(
    store,
    useCallback(() => setHelp(true), []),
  );

  return (
    <VaultContext value={store}>
      <div className="flex h-full min-h-0">
        <Sidebar collapsed={collapsed} onToggle={() => setChosen({ narrow, collapsed: !collapsed })} />
        <div className="flex min-w-0 flex-1 flex-col">
          <TopBar />
          <div className="flex min-h-0 flex-1 [&>*]:min-w-0 [&>*]:flex-1">
            <Current />
          </div>
        </div>
        <NoticeBar />
        <UnsavedChanges />
        <ShortcutsDialog open={help} onClose={() => setHelp(false)} />
      </div>
    </VaultContext>
  );
}
