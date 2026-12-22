import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { ActionRow } from "@/components/form/ActionRow";
import { BusyButton } from "@/components/form/BusyButton";
import { FormError } from "@/components/form/ErrorMessage";
import { FormShell } from "@/components/form/FormShell";
import { PassphraseField, type PassphraseHandle } from "@/components/form/PassphraseField";
import { newPassphraseProblem, repeatProblem } from "@/components/form/passphrase";
import { type Task, useErrors, useTask } from "@/components/form/use-form";
import { PackageForm } from "@/features/recovery/PackageForm";
import { api, type PackageInfo, toAppError } from "@/lib/contract";
import { errorMessage, recordCount } from "@/lib/messages";

type Action = "backUp" | "export" | "verify";

const NOTHING_SAVED = "No file was saved.";

export function RecoveryPage() {
  const id = useId();
  const task = useTask();
  const [open, setOpen] = useState<Action | null>(null);
  const [done, setDone] = useState<{ action: Action; info: PackageInfo } | null>(null);
  const row = (action: Action) => ({
    open: open === action,
    busy: task.busy !== null,
    onOpen: () => {
      setDone(null);
      setOpen(action);
    },
    onClose: () => setOpen(null),
  });
  const finish = (action: Action) => (info: PackageInfo) => {
    setDone({ action, info });
    setOpen(null);
  };
  const result = (action: Action, text: (info: PackageInfo) => ReactNode) =>
    done?.action === action ? text(done.info) : null;

  return (
    <section aria-labelledby={`${id}-title`} className="@container mx-auto w-full max-w-4xl px-6 py-7">
      <h1 id={`${id}-title`} className="font-semibold text-2xl tracking-tight">
        Backup and recovery
      </h1>
      <p className="mt-2 max-w-[62ch] text-muted-foreground leading-relaxed">
        Both are encrypted copies of the whole vault as it is now. Neither is updated later, and LorexisVault
        makes no copy on its own, so make a new one after important changes.
      </p>

      <h2 className="mt-8 font-medium">Make or check a copy</h2>
      <div className="mt-3 divide-y rounded-lg border bg-surface">
        <ActionRow
          {...row("backUp")}
          title="Encrypted backup"
          description="Saves a copy of the vault file and checks that it opens."
          action="Back up"
          result={result("backUp", (info) => (
            <Saved info={info}>Backup saved and checked. It opens with your current vault passphrase.</Saved>
          ))}
        >
          <BackUpForm task={task} onDone={finish("backUp")} onCancel={() => setOpen(null)} />
        </ActionRow>
        <ActionRow
          {...row("export")}
          title="Recovery package"
          description="Saves the vault inside a second layer of encryption, with a passphrase used for nothing else."
          action="Export package"
          result={result("export", (info) => (
            <Saved info={info}>
              Package saved and checked. Keep the recovery passphrase somewhere other than next to the
              package.
            </Saved>
          ))}
        >
          <ExportForm task={task} onDone={finish("export")} onCancel={() => setOpen(null)} />
        </ActionRow>
        <ActionRow
          {...row("verify")}
          title="Check a recovery package"
          description="Confirms that a package is intact and that you know both passphrases. Nothing is restored."
          action="Check package"
          result={result("verify", (info) => (
            <Saved info={info}>The package opens with both passphrases.</Saved>
          ))}
        >
          <PackageForm task={task} onVerified={finish("verify")} onCancel={() => setOpen(null)} />
        </ActionRow>
      </div>
      <p className="mt-3 max-w-[62ch] text-muted-foreground leading-relaxed">
        To open a backup or restore a package, lock this vault, choose “Use another vault” and pick it on the
        welcome screen.
      </p>

      <h2 className="mt-8 font-medium">Which one to use</h2>
      <div className="mt-3 overflow-hidden rounded-lg border">
        <table className="w-full table-fixed text-left leading-relaxed">
          <thead className="bg-sidebar">
            <tr>
              <td className="w-24 @2xl:w-36" />
              <th scope="col" className="px-4 py-2.5 font-medium">
                Encrypted backup
              </th>
              <th scope="col" className="px-4 py-2.5 font-medium">
                Recovery package
              </th>
            </tr>
          </thead>
          <tbody className="divide-y bg-surface align-top [&_td]:px-4 [&_td]:py-3 [&_th]:px-4 [&_th]:py-3 [&_th]:font-normal [&_th]:text-muted-foreground">
            <tr>
              <th scope="row">Use it for</th>
              <td>Everyday copies on a drive you control.</td>
              <td>A copy kept away from this computer, or somewhere you trust less.</td>
            </tr>
            <tr>
              <th scope="row">Opens with</th>
              <td>The vault passphrase of today.</td>
              <td>A separate recovery passphrase and the vault passphrase of today. Both are needed.</td>
            </tr>
            <tr>
              <th scope="row">To use it</th>
              <td>Open it like any vault.</td>
              <td>Restore it, which makes a new vault file.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p className="mt-3 max-w-[62ch] text-muted-foreground leading-relaxed">
        Neither helps if you forget the vault passphrase. Changing the passphrase does not change copies made
        before: each one keeps the passphrase it was made with.
      </p>
    </section>
  );
}

function Saved({ info, children }: { info: PackageInfo; children: ReactNode }) {
  return (
    <>
      <p>{children}</p>
      <p className="mt-1 text-foreground [overflow-wrap:anywhere]">
        <span className="selectable font-medium">{info.file.name}</span>
        <span className="text-muted-foreground">
          {" "}
          in <span className="selectable">{info.file.location}</span>, {recordCount(info)}
        </span>
      </p>
    </>
  );
}

interface FormProps {
  task: Task;
  onDone: (info: PackageInfo) => void;
  onCancel: () => void;
}

function Buttons({ task, onCancel, children }: Pick<FormProps, "task" | "onCancel"> & { children: string }) {
  const busy = task.busy !== null;
  return (
    <div className="flex flex-wrap gap-3">
      <BusyButton type="submit" busy={busy} spinning={busy}>
        {children}
      </BusyButton>
      <BusyButton variant="ghost" busy={busy} onClick={() => !busy && onCancel()}>
        Cancel
      </BusyButton>
    </div>
  );
}

const wrongVaultPassphrase = {
  wrongPassphrase: "That is not the current passphrase of this vault. Nothing was saved.",
};

function BackUpForm({ task, onDone, onCancel }: FormProps) {
  const { errors, fail, clear } = useErrors<"passphrase">();
  const [note, setNote] = useState("");
  const passphrase = useRef<PassphraseHandle>(null);
  useEffect(() => passphrase.current?.focus(), []);

  const submit = () => {
    const value = passphrase.current?.take() ?? "";
    if (value === "") return fail({ passphrase: "Enter the vault passphrase." }, passphrase.current);
    void task.run("work", async () => {
      fail({});
      setNote("");
      try {
        const info = await api.backUp(value);
        if (info) return onDone(info);
        setNote(NOTHING_SAVED);
        passphrase.current?.focus();
      } catch (error) {
        const problem = toAppError(error);
        const { code } = problem;
        const text = errorMessage(problem, wrongVaultPassphrase);
        fail(code === "wrongPassphrase" ? { passphrase: text } : { form: text }, passphrase.current);
      }
    });
  };

  return (
    <FormShell
      label="Encrypted backup"
      busy={task.busy !== null}
      progress="Choose where to save the backup. Then it is written and checked, which takes a few seconds."
      onSubmit={submit}
    >
      <PassphraseField
        ref={passphrase}
        label="Vault passphrase"
        busy={task.busy !== null}
        error={errors.passphrase}
        onEdit={() => clear("passphrase", "form")}
        hint="Asked for again because LorexisVault does not keep it while the vault is open."
      />
      <FormError>{errors.form}</FormError>
      <p role="status" className="text-muted-foreground empty:absolute">
        {note}
      </p>
      <Buttons task={task} onCancel={onCancel}>
        Choose where to save
      </Buttons>
    </FormShell>
  );
}

function ExportForm({ task, onDone, onCancel }: FormProps) {
  const { errors, fail, clear } = useErrors<"passphrase" | "recovery" | "repeat">();
  const [note, setNote] = useState("");
  const passphrase = useRef<PassphraseHandle>(null);
  const recovery = useRef<PassphraseHandle>(null);
  const repeat = useRef<PassphraseHandle>(null);
  const busy = task.busy !== null;
  useEffect(() => passphrase.current?.focus(), []);

  const submit = () => {
    const vaultValue = passphrase.current?.read() ?? "";
    const recoveryValue = recovery.current?.read() ?? "";
    const problems = {
      passphrase: vaultValue ? undefined : "Enter the vault passphrase.",
      recovery:
        newPassphraseProblem(recoveryValue) ??
        (recoveryValue === vaultValue
          ? "Choose a passphrase that differs from the vault passphrase. With the same one, whoever learns it can open both layers."
          : undefined),
      repeat: repeatProblem(recoveryValue, repeat.current?.read() ?? ""),
    };
    const first =
      (problems.passphrase && passphrase.current) ||
      (problems.recovery && recovery.current) ||
      (problems.repeat && repeat.current);
    if (first) return fail(problems, first);

    for (const field of [passphrase, recovery, repeat]) field.current?.take();
    void task.run("work", async () => {
      fail({});
      setNote("");
      try {
        const info = await api.exportRecovery(vaultValue, recoveryValue);
        if (info) return onDone(info);
        setNote(NOTHING_SAVED);
        passphrase.current?.focus();
      } catch (error) {
        const problem = toAppError(error);
        const { code } = problem;
        const text = errorMessage(problem, wrongVaultPassphrase);
        if (code === "wrongPassphrase") fail({ passphrase: text }, passphrase.current);
        else if (code === "weakPassphrase") fail({ recovery: text }, recovery.current);
        else fail({ form: text }, passphrase.current);
      }
    });
  };

  return (
    <FormShell
      label="Recovery package"
      busy={busy}
      progress="Choose where to save the package. Then it is encrypted and checked, which can take a while."
      onSubmit={submit}
    >
      <PassphraseField
        ref={passphrase}
        label="Vault passphrase"
        busy={busy}
        error={errors.passphrase}
        onEdit={() => clear("passphrase", "form")}
      />
      <PassphraseField
        ref={recovery}
        label="New recovery passphrase"
        isNew
        busy={busy}
        error={errors.recovery}
        onEdit={() => clear("recovery", "form")}
        hint="At least 12 characters, and different from the vault passphrase. It cannot be reset either."
      />
      <PassphraseField
        ref={repeat}
        label="Repeat recovery passphrase"
        busy={busy}
        error={errors.repeat}
        onEdit={() => clear("repeat", "form")}
      />
      <FormError>{errors.form}</FormError>
      <p role="status" className="text-muted-foreground empty:absolute">
        {note}
      </p>
      <Buttons task={task} onCancel={onCancel}>
        Choose where to save
      </Buttons>
    </FormShell>
  );
}
