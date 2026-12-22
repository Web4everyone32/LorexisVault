import { useEffect, useId, useRef, useState } from "react";
import { ActionRow } from "@/components/form/ActionRow";
import { BusyButton } from "@/components/form/BusyButton";
import { FieldError, FormError } from "@/components/form/ErrorMessage";
import { FormShell } from "@/components/form/FormShell";
import { PassphraseField, type PassphraseHandle } from "@/components/form/PassphraseField";
import { newPassphraseProblem, repeatProblem } from "@/components/form/passphrase";
import { type Task, useErrors } from "@/components/form/use-form";
import { clearOutcome, jobDone, jobFailed, useJobRow, useVaultTask } from "@/components/form/vault-job";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { api, toAppError } from "@/lib/contract";
import { errorMessage } from "@/lib/messages";

type Action = "passphrase" | "rotate";
interface FormProps {
  task: Task;
  onDone: () => void;
  onCancel: () => void;
}

const wrongCurrent = {
  wrongPassphrase: "That is not the current passphrase of this vault.",
};

/** Changing the passphrase and replacing the vault key. Both ask for the passphrase again. */
export function VaultKeyRows() {
  const [open, setOpen] = useState<Action | null>(null);
  const states = { passphrase: useJobRow("passphrase"), rotate: useJobRow("rotate") };
  const tasks = { passphrase: useVaultTask("passphrase"), rotate: useVaultTask("rotate") };
  const close = () => {
    clearOutcome();
    setOpen(null);
  };
  const row = (action: Action) => ({
    ...states[action],
    open: open === action,
    onOpen: () => {
      clearOutcome();
      setOpen(action);
    },
    onClose: close,
  });
  const form = (action: Action) => ({ task: tasks[action], onDone: () => setOpen(null), onCancel: close });
  return (
    <>
      <ActionRow
        {...row("passphrase")}
        title="Vault passphrase"
        description="Changes what opens this vault file. Backups and recovery packages you already have keep the passphrase they were made with."
        action="Change passphrase"
      >
        <ChangeForm {...form("passphrase")} />
      </ActionRow>
      <ActionRow
        {...row("rotate")}
        title="Vault key"
        description="Makes a new key and encrypts every entry again with it. Your passphrase stays the same. This is rarely needed; use it if you think the old key was exposed."
        action="Replace key"
      >
        <RotateForm {...form("rotate")} />
      </ActionRow>
    </>
  );
}

function ChangeForm({ task, onDone, onCancel }: FormProps) {
  const { errors, fail, clear } = useErrors<"current" | "next" | "repeat">();
  const current = useRef<PassphraseHandle>(null);
  const next = useRef<PassphraseHandle>(null);
  const repeat = useRef<PassphraseHandle>(null);
  const busy = task.busy !== null;
  useEffect(() => current.current?.focus(), []);

  const submit = () => {
    const currentValue = current.current?.read() ?? "";
    const nextValue = next.current?.read() ?? "";
    const problems = {
      current: currentValue ? undefined : "Enter the current passphrase.",
      next:
        newPassphraseProblem(nextValue) ??
        (nextValue === currentValue ? "This is the same as the current passphrase." : undefined),
      repeat: repeatProblem(nextValue, repeat.current?.read() ?? ""),
    };
    const first =
      (problems.current && current.current) ||
      (problems.next && next.current) ||
      (problems.repeat && repeat.current);
    if (first) return fail(problems, first);

    for (const field of [current, next, repeat]) field.current?.take();
    void task.run("work", async () => {
      fail({});
      try {
        await api.changePassphrase(currentValue, nextValue);
        jobDone("passphrase");
        onDone();
      } catch (error) {
        const problem = toAppError(error);
        const { code } = problem;
        const text = errorMessage(problem, wrongCurrent);
        jobFailed("passphrase", problem, text);
        if (code === "wrongPassphrase") fail({ current: text }, current.current);
        else if (code === "weakPassphrase") fail({ next: text }, next.current);
        else fail({ form: text }, current.current);
      }
    });
  };

  return (
    <FormShell
      label="Change vault passphrase"
      busy={busy}
      progress="Deriving the old and the new key. This takes a few seconds."
      onSubmit={submit}
    >
      <PassphraseField
        ref={current}
        label="Current passphrase"
        busy={busy}
        error={errors.current}
        onEdit={() => clear("current", "form")}
      />
      <PassphraseField
        ref={next}
        label="New passphrase"
        isNew
        busy={busy}
        error={errors.next}
        onEdit={() => clear("next", "form")}
        hint="At least 12 characters. Several unrelated words picked at random work well."
      />
      <PassphraseField
        ref={repeat}
        label="Repeat new passphrase"
        busy={busy}
        error={errors.repeat}
        onEdit={() => clear("repeat", "form")}
      />
      <FormError>{errors.form}</FormError>
      <div className="flex flex-wrap gap-3">
        <BusyButton type="submit" busy={busy} spinning={busy}>
          Change passphrase
        </BusyButton>
        <BusyButton variant="ghost" busy={busy} onClick={() => !busy && onCancel()}>
          Cancel
        </BusyButton>
      </div>
    </FormShell>
  );
}

function RotateForm({ task, onDone, onCancel }: FormProps) {
  const id = useId();
  const { errors, fail, clear } = useErrors<"passphrase" | "understood">();
  const [understood, setUnderstood] = useState(false);
  const passphrase = useRef<PassphraseHandle>(null);
  const checkbox = useRef<HTMLButtonElement>(null);
  const busy = task.busy !== null;
  useEffect(() => passphrase.current?.focus(), []);

  const submit = () => {
    const problems = {
      passphrase: passphrase.current?.read() ? undefined : "Enter the vault passphrase.",
      understood: understood ? undefined : "Confirm that you want to replace the key.",
    };
    const first = (problems.passphrase && passphrase.current) || (problems.understood && checkbox.current);
    if (first) return fail(problems, first);

    const value = passphrase.current?.take() ?? "";
    void task.run("work", async () => {
      fail({});
      try {
        await api.rotateKey(value);
        jobDone("rotate");
        onDone();
      } catch (error) {
        const problem = toAppError(error);
        const { code } = problem;
        const text = errorMessage(problem, wrongCurrent);
        jobFailed("rotate", problem, text);
        fail(code === "wrongPassphrase" ? { passphrase: text } : { form: text }, passphrase.current);
      }
    });
  };

  return (
    <FormShell
      label="Replace vault key"
      busy={busy}
      progress="Encrypting every entry again. Keep the application open."
      onSubmit={submit}
    >
      <PassphraseField
        ref={passphrase}
        label="Vault passphrase"
        busy={busy}
        error={errors.passphrase}
        onEdit={() => clear("passphrase", "form")}
      />
      <div className="grid gap-2">
        <div className="flex items-start gap-3">
          <Checkbox
            ref={checkbox}
            id={`${id}-understood`}
            checked={understood}
            onCheckedChange={(checked) => {
              setUnderstood(checked === true);
              clear("understood");
            }}
            aria-invalid={errors.understood ? true : undefined}
            aria-describedby={errors.understood ? `${id}-understood-error` : undefined}
            className="mt-0.5"
          />
          <Label htmlFor={`${id}-understood`} className="block font-normal leading-relaxed">
            Replace the key now. I understand that copies made before keep the old key and are not protected
            by this.
          </Label>
        </div>
        {errors.understood && <FieldError id={`${id}-understood-error`}>{errors.understood}</FieldError>}
      </div>
      <FormError>{errors.form}</FormError>
      <div className="flex flex-wrap gap-3">
        <BusyButton type="submit" busy={busy} spinning={busy}>
          Replace vault key
        </BusyButton>
        <BusyButton variant="ghost" busy={busy} onClick={() => !busy && onCancel()}>
          Cancel
        </BusyButton>
      </div>
    </FormShell>
  );
}
