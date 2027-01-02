import { useEffect, useRef, useState } from "react";
import { BusyButton } from "@/components/form/BusyButton";
import { FormError } from "@/components/form/ErrorMessage";
import type { Task } from "@/components/form/use-form";
import { useErrors } from "@/components/form/use-form";
import { enter } from "@/features/gate/enter";
import { ScreenHeading } from "@/features/gate/ScreenHeading";
import { PackageForm } from "@/features/recovery/PackageForm";
import { api, type PackageInfo, toAppError } from "@/lib/contract";
import { errorMessage, recordCount } from "@/lib/messages";

export function RestoreVault({ task, onBack }: { task: Task; onBack: () => void }) {
  const [restored, setRestored] = useState<PackageInfo | null>(null);
  if (restored) return <Restored task={task} vault={restored} onLeave={onBack} />;
  return (
    <>
      <ScreenHeading title="Restore from a recovery package" busy={task.busy !== null} onBack={onBack}>
        <p>
          This makes a new, separate vault file from the package. The package is not changed, and no existing
          vault is replaced.
        </p>
      </ScreenHeading>
      <PackageForm task={task} onRestored={setRestored} />
    </>
  );
}

function Restored({ task, vault, onLeave }: { task: Task; vault: PackageInfo; onLeave: () => void }) {
  const [notSelected, setNotSelected] = useState(false);
  const { errors, fail } = useErrors<never>();
  const heading = useRef<HTMLHeadingElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => heading.current?.focus(), []);
  // The store follows the service only now, because selecting the new vault replaces
  // this screen with the unlock screen. The service can also have saved the vault
  // without selecting it, and then the user has to open it.
  const next = () =>
    task.run("dialog", async () => {
      try {
        const session = await enter(api.session);
        if (session?.phase === "noVault") setNotSelected(true);
      } catch (error) {
        fail({ form: errorMessage(toAppError(error)) }, button.current);
      }
    });
  return (
    <>
      <h1 ref={heading} tabIndex={-1} className="font-semibold text-2xl tracking-tight outline-none">
        Vault restored
      </h1>
      <p className="mt-2 text-muted-foreground leading-relaxed">
        {recordCount(vault)} checked and written to a new vault.
      </p>
      <div className="mt-6 rounded-lg border bg-surface px-5 py-4 leading-snug">
        <p className="selectable font-medium [overflow-wrap:anywhere]">{vault.file.name}</p>
        <p className="selectable text-muted-foreground [overflow-wrap:anywhere]">{vault.file.location}</p>
      </div>
      <h2 className="mt-6 font-medium">What to do next</h2>
      <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-muted-foreground leading-relaxed">
        <li>Unlock the new vault with the vault passphrase you just used.</li>
        <li>Check that your entries are there.</li>
        <li>Keep the package until you have made a new backup. It was not changed.</li>
      </ol>
      <FormError className="mt-5">{errors.form}</FormError>
      <p role="status" className="mt-5 leading-relaxed empty:absolute">
        {notSelected &&
          "The vault is saved, but it could not be opened from here. Go to the welcome screen and choose “Open a vault or backup”."}
      </p>
      <BusyButton
        ref={button}
        size="lg"
        busy={task.busy !== null}
        onClick={notSelected ? onLeave : next}
        className="mt-7"
      >
        {notSelected ? "Go to the welcome screen" : "Continue to unlock"}
      </BusyButton>
    </>
  );
}
