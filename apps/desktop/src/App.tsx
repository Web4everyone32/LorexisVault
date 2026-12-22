import { invoke } from "@tauri-apps/api/core";
import { Dialog } from "radix-ui";
import { useEffect, useState } from "react";

export function App() {
  const [version, setVersion] = useState<string>();
  useEffect(() => {
    invoke<{ version: string }>("app_info").then((info) => setVersion(info.version));
  }, []);
  return (
    <main className="grid min-h-screen place-items-center bg-[#0d1117] font-sans text-slate-100">
      <Dialog.Root>
        <Dialog.Trigger className="rounded-lg bg-teal-700 px-4 py-2">LorexisVault {version}</Dialog.Trigger>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 bg-black/60" />
          <Dialog.Content className="fixed top-1/3 left-1/3 rounded-xl bg-slate-800 p-6 text-white">
            <Dialog.Title>About</Dialog.Title>
            <Dialog.Description>Experimental build {version}</Dialog.Description>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </main>
  );
}
