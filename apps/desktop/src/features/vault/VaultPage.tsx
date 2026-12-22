import { useEffect } from "react";
import { cn } from "@/lib/utils";
import { EntryDetailPane } from "./EntryDetailPane";
import { EntryEditor } from "./EntryEditor";
import { EntryListPane } from "./EntryListPane";
import { ENTRIES_ID } from "./hooks";
import { useVault, useVaultStore } from "./store";

/** List and detail side by side, or one at a time when there is no room. */
export function VaultPage() {
  const store = useVaultStore();
  // Another page may have changed the vault since the entry was loaded.
  useEffect(() => store.getState().reloadDetail(), [store]);
  const open = useVault((state) => state.detailOpen);
  const editor = useVault((state) => state.editor);
  return (
    <main aria-label="Vault" className="@container flex min-h-0 min-w-0 flex-1">
      <section
        id={ENTRIES_ID}
        aria-label="Entries"
        className={cn(
          "min-h-0 w-full flex-col border-r @2xl:flex @2xl:w-72 @2xl:shrink-0 @4xl:w-80",
          open ? "hidden" : "flex",
        )}
      >
        <EntryListPane />
      </section>
      <section
        aria-label={editor ? "Editor" : "Entry details"}
        className={cn("min-h-0 min-w-0 flex-1 flex-col bg-surface @2xl:flex", open ? "flex" : "hidden")}
      >
        {editor ? <EntryEditor key={editor.key} target={editor} /> : <EntryDetailPane />}
      </section>
    </main>
  );
}
