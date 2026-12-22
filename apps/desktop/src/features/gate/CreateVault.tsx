import { useId, useRef, useState } from "react";
import { BusyButton } from "@/components/form/BusyButton";
import { FieldError, FormError } from "@/components/form/ErrorMessage";
import { FileChoice } from "@/components/form/FileChoice";
import { FormShell } from "@/components/form/FormShell";
import { PassphraseField, type PassphraseHandle } from "@/components/form/PassphraseField";
import { newPassphraseProblem, repeatProblem } from "@/components/form/passphrase";
import { type Task, useErrors } from "@/components/form/use-form";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { enter } from "@/features/gate/enter";
import { ScreenHeading } from "@/features/gate/ScreenHeading";
import { api, toAppError, type VaultRef } from "@/lib/contract";
import { errorMessage } from "@/lib/messages";

export function CreateVault({ task, onBack }: { task: Task; onBack: () => void }) {
  const id = useId();
  const [place, setPlace] = useState<VaultRef | null>(null);
  const [understood, setUnderstood] = useState(false);
  const { errors, fail, clear } = useErrors<"place" | "passphrase" | "repeat" | "understood">();
  const placeButton = useRef<HTMLButtonElement>(null);
  const passphrase = useRef<PassphraseHandle>(null);
  const repeat = useRef<PassphraseHandle>(null);
  const checkbox = useRef<HTMLButtonElement>(null);
  const busy = task.busy !== null;

  const choose = () =>
    task.run("dialog", async () => {
      try {
        const chosen = await api.vaultChooseNew();
        if (!chosen) return;
        setPlace(chosen);
        clear("place", "form");
        if (!passphrase.current?.read()) passphrase.current?.focus();
      } catch (error) {
        fail({ place: errorMessage(toAppError(error)) }, placeButton.current);
      }
    });

  const submit = () => {
    // Also while a dialog is open, or the typed text would be dropped for nothing.
    if (busy) return;
    const value = passphrase.current?.read() ?? "";
    const problems = {
      place: place ? undefined : "Choose where to save the vault.",
      passphrase: newPassphraseProblem(value),
      repeat: repeatProblem(value, repeat.current?.read() ?? ""),
      understood: understood ? undefined : "Confirm that you have read this.",
    };
    const first =
      (problems.place && placeButton.current) ||
      (problems.passphrase && passphrase.current) ||
      (problems.repeat && repeat.current) ||
      (problems.understood && checkbox.current);
    if (first) return fail(problems, first);

    passphrase.current?.take();
    repeat.current?.take();
    void task.run("work", async () => {
      fail({});
      try {
        await enter(() => api.vaultCreate(value));
      } catch (error) {
        const problem = toAppError(error);
        const { code } = problem;
        const text = errorMessage(problem, { nothingChosen: "Choose where to save the vault." });
        if (code === "alreadyExists" || code === "nothingChosen" || problem.field === "destination") {
          setPlace(null);
          fail({ place: text }, placeButton.current);
        } else if (code === "weakPassphrase") fail({ passphrase: text }, passphrase.current);
        else fail({ form: text }, passphrase.current);
      }
    });
  };

  return (
    <>
      <ScreenHeading title="Create a vault" busy={busy} onBack={onBack}>
        <p>One file holds everything, encrypted with a key that only your passphrase can unlock.</p>
      </ScreenHeading>
      <FormShell
        label="Create a vault"
        busy={task.busy === "work"}
        progress="Deriving the key from your passphrase. This is slow on purpose and can take a few seconds."
        onSubmit={submit}
      >
        <FileChoice
          ref={placeButton}
          label="Location"
          choose="Choose location"
          change="Change"
          empty="No location chosen"
          file={place}
          error={errors.place}
          busy={busy}
          onChoose={choose}
        />
        <PassphraseField
          ref={passphrase}
          label="Passphrase"
          isNew
          busy={busy}
          error={errors.passphrase}
          onEdit={() => clear("passphrase", "form")}
          hint="At least 12 characters. Several unrelated words picked at random work well. Avoid quotes, names, and anything you use elsewhere."
        />
        <PassphraseField
          ref={repeat}
          label="Repeat passphrase"
          busy={busy}
          error={errors.repeat}
          onEdit={() => clear("repeat", "form")}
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
              I understand that nobody can reset a forgotten passphrase. Without it this vault, its backups
              and its recovery packages cannot be opened.
            </Label>
          </div>
          {errors.understood && <FieldError id={`${id}-understood-error`}>{errors.understood}</FieldError>}
        </div>
        <FormError>{errors.form}</FormError>
        <BusyButton
          type="submit"
          size="lg"
          busy={busy}
          spinning={task.busy === "work"}
          className="justify-self-start"
        >
          {task.busy === "work" ? "Creating vault" : "Create vault"}
        </BusyButton>
      </FormShell>
    </>
  );
}
