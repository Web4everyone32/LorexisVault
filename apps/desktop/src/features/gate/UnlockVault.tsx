import { useEffect, useRef } from "react";
import { BusyButton } from "@/components/form/BusyButton";
import { FormError } from "@/components/form/ErrorMessage";
import { FormShell } from "@/components/form/FormShell";
import { PassphraseField, type PassphraseHandle } from "@/components/form/PassphraseField";
import { type Task, useErrors } from "@/components/form/use-form";
import { enter } from "@/features/gate/enter";
import { api, toAppError } from "@/lib/contract";
import { errorMessage, lockMessage } from "@/lib/messages";
import { useSession } from "@/state/session";

const LOCKED_MEANWHILE = "The vault was locked again while it was opening. Enter your passphrase once more.";

export function UnlockVault({ task }: { task: Task }) {
  const vault = useSession((state) => state.session?.vault);
  const reason = useSession((state) => state.lockReason);
  const locksOnMinimize = useSession((state) => state.settings?.lockOnMinimize ?? false);
  const { errors, fail, clear } = useErrors<"passphrase">();
  const passphrase = useRef<PassphraseHandle>(null);
  const busy = task.busy !== null;
  useEffect(() => passphrase.current?.focus(), []);

  const submit = () => {
    // Also while a dialog is open, or the typed text would be dropped for nothing.
    if (busy) return;
    const value = passphrase.current?.take() ?? "";
    if (value === "") return fail({ passphrase: "Enter your passphrase." }, passphrase.current);
    void task.run("work", async () => {
      fail({});
      try {
        const session = await enter(() => api.unlock(value));
        if (session?.phase === "locked") fail({ form: LOCKED_MEANWHILE }, passphrase.current);
      } catch (error) {
        const problem = toAppError(error);
        const { code } = problem;
        const text = errorMessage(problem, { locked: LOCKED_MEANWHILE });
        fail(code === "wrongPassphrase" ? { passphrase: text } : { form: text }, passphrase.current);
      }
    });
  };

  const leave = () =>
    task.run("dialog", async () => {
      try {
        await enter(api.vaultClose);
      } catch (error) {
        fail({ form: errorMessage(toAppError(error)) }, passphrase.current);
      }
    });

  return (
    <>
      {reason && <p className="mb-3 text-emerald">{lockMessage(reason, locksOnMinimize)}</p>}
      <h1 className="font-semibold text-3xl tracking-tight [overflow-wrap:anywhere]">
        Unlock {vault?.name ?? "your vault"}
      </h1>
      {vault && (
        <p className="selectable mt-2 text-muted-foreground [overflow-wrap:anywhere]">{vault.location}</p>
      )}
      <FormShell
        label="Unlock vault"
        busy={task.busy === "work"}
        progress="Deriving the key from your passphrase. This is slow on purpose."
        onSubmit={submit}
        className="mt-7"
      >
        <PassphraseField
          ref={passphrase}
          label="Passphrase"
          busy={busy}
          error={errors.passphrase}
          onEdit={() => clear("passphrase", "form")}
        />
        <FormError>{errors.form}</FormError>
        <div className="flex flex-wrap items-center gap-3">
          <BusyButton type="submit" size="lg" busy={busy} spinning={task.busy === "work"}>
            {task.busy === "work" ? "Unlocking" : "Unlock"}
          </BusyButton>
          <BusyButton variant="ghost" size="lg" busy={busy} onClick={leave}>
            Use another vault
          </BusyButton>
        </div>
      </FormShell>
    </>
  );
}
