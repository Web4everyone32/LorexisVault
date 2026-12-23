import { Check } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { BusyButton } from "@/components/form/BusyButton";
import { FormError } from "@/components/form/ErrorMessage";
import { FileChoice } from "@/components/form/FileChoice";
import { FormShell } from "@/components/form/FormShell";
import { PassphraseField, type PassphraseHandle } from "@/components/form/PassphraseField";
import { type Task, useErrors } from "@/components/form/use-form";
import { type AppError, api, type PackageInfo, toAppError, type VaultRef } from "@/lib/contract";
import { errorMessage, recordCount } from "@/lib/messages";

interface Props {
  task: Task;
  /** Offer to restore as well as to check. */
  onRestored?: (vault: PackageInfo) => void;
  /** Called instead of showing the result here. */
  onVerified?: (info: PackageInfo) => void;
  /** Also called when the form is gone by the time the package has been checked. */
  onFailed?: (error: AppError, text: string) => void;
  onCancel?: () => void;
}

/** Choose a recovery package, then check it or restore it, with both passphrases. */
export function PackageForm({ task, onRestored, onVerified, onFailed, onCancel }: Props) {
  const [file, setFile] = useState<VaultRef | null>(null);
  const [action, setAction] = useState<"verify" | "restore">("verify");
  const [note, setNote] = useState<string | null>(null);
  const [verified, setVerified] = useState<PackageInfo | null>(null);
  const { errors, fail, clear } = useErrors<"file" | "recovery" | "passphrase">();
  const fileButton = useRef<HTMLButtonElement>(null);
  const recovery = useRef<PassphraseHandle>(null);
  const passphrase = useRef<PassphraseHandle>(null);
  const busy = task.busy !== null;

  // On the welcome side the heading takes focus; here nothing else does.
  const standalone = !onRestored;
  useEffect(() => {
    if (standalone) fileButton.current?.focus();
  }, [standalone]);

  const choose = () =>
    task.run("dialog", async () => {
      try {
        const chosen = await api.recoveryChoose();
        if (!chosen) return;
        setFile(chosen);
        setVerified(null);
        setNote(null);
        clear("file", "form");
        if (!recovery.current?.read()) recovery.current?.focus();
      } catch (error) {
        fail({ file: errorMessage(toAppError(error)) }, fileButton.current);
      }
    });

  const start = (kind: "verify" | "restore") => {
    if (busy) return;
    const problems = {
      file: file ? undefined : "Choose a recovery package.",
      recovery: recovery.current?.read() ? undefined : "Enter the recovery passphrase.",
      passphrase: passphrase.current?.read() ? undefined : "Enter the vault passphrase.",
    };
    const first =
      (problems.file && fileButton.current) ||
      (problems.recovery && recovery.current) ||
      (problems.passphrase && passphrase.current);
    if (first) return fail(problems, first);

    const recoveryValue = recovery.current?.take() ?? "";
    const passphraseValue = passphrase.current?.take() ?? "";
    setAction(kind);
    setNote(null);
    setVerified(null);
    void task.run("work", async () => {
      fail({});
      try {
        if (kind === "restore") {
          const vault = await api.recoveryRestore(recoveryValue, passphraseValue);
          if (vault) onRestored?.(vault);
          else setNote("No vault was saved.");
        } else {
          const info = await api.recoveryVerify(recoveryValue, passphraseValue);
          if (onVerified) onVerified(info);
          else setVerified(info);
        }
      } catch (error) {
        const problem = toAppError(error);
        const { code } = problem;
        const text = errorMessage(problem, {
          nothingChosen: "Choose a recovery package.",
          wrongPassphrase:
            "The recovery passphrase is right, but the vault passphrase did not open the vault inside. Use the one the vault had when the package was made.",
          unsupportedFile: "That file is not a recovery package this version can open.",
          damaged: "The package is damaged or was altered, so it was not used. Try another copy.",
          io:
            kind === "verify"
              ? "The package could not be checked. Checking needs space and permission to write in the folder that holds it; if it is on read-only media, copy it to this computer first."
              : "The package could not be read, or the new vault could not be written. Check that both drives are connected and have space.",
        });
        onFailed?.(problem, text);
        if (code === "wrongRecoveryPassphrase") fail({ recovery: text }, recovery.current);
        else if (code === "wrongPassphrase") fail({ passphrase: text }, passphrase.current);
        else if (code === "nothingChosen" || code === "unsupportedFile" || code === "damaged")
          fail({ file: text }, fileButton.current);
        else fail({ form: text }, onRestored ? recovery.current : fileButton.current);
      }
    });
  };

  const working = task.busy === "work";
  return (
    <FormShell
      label={onRestored ? "Restore from a recovery package" : "Check a recovery package"}
      busy={working}
      progress={
        action === "restore"
          ? "Choose where to save the new vault. Then the package is decrypted, checked and written, which can take a while."
          : "Decrypting and checking the package. This can take a while."
      }
      onSubmit={() => start(onRestored ? "restore" : "verify")}
    >
      <FileChoice
        ref={fileButton}
        label="Recovery package"
        choose="Choose package"
        change="Change"
        empty="No package chosen"
        file={file}
        error={errors.file}
        busy={busy}
        onChoose={choose}
      />
      <PassphraseField
        ref={recovery}
        label="Recovery passphrase"
        busy={busy}
        error={errors.recovery}
        onEdit={() => clear("recovery", "form")}
        hint="The one chosen when the package was exported."
      />
      <PassphraseField
        ref={passphrase}
        label="Vault passphrase"
        busy={busy}
        error={errors.passphrase}
        onEdit={() => clear("passphrase", "form")}
        hint="The one the vault had at that time, even if you changed it later."
      />
      <FormError>{errors.form}</FormError>
      <div role="status" className="leading-snug empty:absolute">
        {verified ? (
          <div className="flex gap-2.5 text-emerald">
            <Check aria-hidden className="mt-0.5 size-4 shrink-0" />
            <p className="[overflow-wrap:anywhere]">
              {verified.file.name} opens with both passphrases and holds {recordCount(verified)}. Nothing was
              restored.
            </p>
          </div>
        ) : (
          note && <p className="text-muted-foreground">{note}</p>
        )}
      </div>
      <div className="flex flex-wrap gap-3">
        <BusyButton type="submit" busy={busy} spinning={working && (action === "restore" || !onRestored)}>
          {onRestored ? "Restore to a new vault" : "Check package"}
        </BusyButton>
        {onRestored && (
          <BusyButton
            variant="outline"
            busy={busy}
            spinning={working && action === "verify"}
            onClick={() => start("verify")}
          >
            Only check it
          </BusyButton>
        )}
        {onCancel && (
          <BusyButton variant="ghost" busy={busy} onClick={() => !busy && onCancel()}>
            Cancel
          </BusyButton>
        )}
      </div>
    </FormShell>
  );
}
