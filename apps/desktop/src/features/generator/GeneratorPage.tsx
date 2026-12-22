import { CopyIcon, DicesIcon, EyeIcon, EyeOffIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { SecretText } from "@/components/common/SecretText";
import { useConceal } from "@/components/common/use-conceal";
import { Button } from "@/components/ui/button";
import { errorText } from "@/features/vault/errors";
import { useVaultStore } from "@/features/vault/store";
import { api } from "@/lib/contract";
import { useSession } from "@/state/session";
import { defaultsFrom, GeneratorControls, optionProblem } from "./GeneratorControls";

export function GeneratorPage() {
  const store = useVaultStore();
  const [options, setOptions] = useState(() => defaultsFrom(useSession.getState().settings));
  const [password, setPassword] = useState<string | null>(null);
  const [shown, setShown] = useState<number | null>(null);
  const mounted = useRef(false);
  useConceal(shown, () => setShown(null));
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const fail = (error: unknown) => {
    const { fail, notify } = store.getState();
    notify({ text: errorText(fail(error)), tone: "error" });
  };
  const generate = async () => {
    try {
      const value = await api.generate(options);
      if (!mounted.current) return;
      setPassword(value);
      setShown(Date.now());
    } catch (error) {
      fail(error);
    }
  };
  const copy = async () => {
    if (password === null) return;
    try {
      const { clearsInSeconds } = await api.copyGenerated(password);
      store
        .getState()
        .notify({ text: "Password copied.", tone: "info", clearsAt: Date.now() + clearsInSeconds * 1000 });
    } catch (error) {
      fail(error);
    }
  };

  return (
    <main
      aria-label="Generator"
      className="min-h-0 min-w-0 flex-1 overflow-y-auto [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin] bg-surface"
    >
      <div className="mx-auto max-w-2xl px-6 pt-8 pb-20">
        <h1 className="font-semibold text-2xl tracking-tight">Password generator</h1>
        <p className="mt-1.5 text-pretty text-muted-foreground">
          Generated passwords are not saved. Copy one, or generate it while you edit a login.
        </p>

        <section aria-label="Generated password" className="mt-8 border-y py-5">
          <div className="min-h-16 text-xl leading-8">
            {password === null && <p className="text-base text-muted-foreground">Nothing generated yet.</p>}
            {password !== null && shown === null && (
              <p className="font-mono tracking-widest text-muted-foreground">
                <span className="sr-only">Hidden</span>
                <span aria-hidden>••••••••••••</span>
              </p>
            )}
            {password !== null && shown !== null && <SecretText value={password} />}
          </div>
          <p role="status" className="mt-1 min-h-5 text-muted-foreground text-xs tabular-nums">
            {password !== null && `${[...password].length} characters`}
          </p>
          <div className="mt-4 flex flex-wrap gap-2">
            <Button disabled={optionProblem(options) !== null} onClick={generate}>
              <DicesIcon />
              {password === null ? "Generate" : "Generate another"}
            </Button>
            {password !== null && (
              <>
                <Button variant="outline" onClick={copy}>
                  <CopyIcon />
                  Copy
                </Button>
                <Button variant="ghost" onClick={() => setShown(shown === null ? Date.now() : null)}>
                  {shown === null ? <EyeIcon /> : <EyeOffIcon />}
                  {shown === null ? "Show" : "Hide"}
                </Button>
              </>
            )}
          </div>
        </section>

        <div className="mt-6">
          <GeneratorControls options={options} onChange={setOptions} />
        </div>
      </div>
    </main>
  );
}
