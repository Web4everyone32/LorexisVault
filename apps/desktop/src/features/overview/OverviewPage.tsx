import { ChevronRightIcon, TriangleAlertIcon } from "lucide-react";
import type * as React from "react";
import { useState } from "react";
import { EmptyState } from "@/components/common/EmptyState";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { entryHint } from "@/features/vault/EntryListPane";
import { errorText } from "@/features/vault/errors";
import { Monogram } from "@/features/vault/Monogram";
import { useVault, useVaultStore } from "@/features/vault/store";
import type { EntrySummary, Overview, View } from "@/lib/contract";
import { useSession } from "@/state/session";

const FIRST = 5;
const relative = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });

const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

function useOpen() {
  const store = useVaultStore();
  const setPage = useSession((state) => state.setPage);
  return {
    entry: (id: string) => {
      const { browse, select, focusOn } = store.getState();
      browse({});
      select(id, { open: true });
      focusOn("detail");
      setPage("vault");
    },
    view: (view: View) => {
      store.getState().browse({ view });
      setPage("vault");
    },
  };
}

function EntryRow({ entry, aside }: { entry: EntrySummary; aside?: string }) {
  const open = useOpen();
  return (
    <li>
      <button
        type="button"
        onClick={() => open.entry(entry.id)}
        className="group -mx-2 flex w-[calc(100%+1rem)] items-center gap-3 rounded-md px-2 py-2 text-left outline-none hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring"
      >
        <Monogram title={entry.title} kind={entry.kind} />
        <span className="min-w-0 flex-1">
          <span className="block truncate font-medium">{entry.title}</span>
          <span className="block truncate text-muted-foreground text-xs leading-5">{entryHint(entry)}</span>
        </span>
        {aside && <span className="shrink-0 text-muted-foreground text-xs tabular-nums">{aside}</span>}
        <ChevronRightIcon aria-hidden className="size-4 shrink-0 text-muted-foreground" />
      </button>
    </li>
  );
}

function Rows({ entries, label }: { entries: EntrySummary[]; label: string }) {
  const [all, setAll] = useState(false);
  return (
    <>
      <ul aria-label={label}>
        {(all ? entries : entries.slice(0, FIRST)).map((entry) => (
          <EntryRow key={entry.id} entry={entry} />
        ))}
      </ul>
      {entries.length > FIRST && (
        <Button variant="link" className="h-8 px-0" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${entries.length}`}
        </Button>
      )}
    </>
  );
}

function Finding({ title, children, advice }: { title: string; advice: string; children: React.ReactNode }) {
  return (
    <section className="border-t py-5">
      <h3 className="font-medium">{title}</h3>
      <p className="mt-0.5 mb-2 text-pretty text-muted-foreground">{advice}</p>
      {children}
    </section>
  );
}

function Findings({ overview }: { overview: Overview }) {
  const { logins, withoutPassword, shortPasswords, reusedPasswords } = overview;
  if (withoutPassword.length + shortPasswords.length + reusedPasswords.length === 0)
    return (
      <p className="border-t py-5 text-pretty">
        {logins === 0
          ? "There are no logins to check yet."
          : "Nothing to report. Every login has a password of at least 12 characters, and no two logins share one."}
      </p>
    );
  return (
    <>
      {reusedPasswords.length > 0 && (
        <Finding
          title={`${plural(reusedPasswords.length, "password is", "passwords are")} used more than once`}
          advice="If one of these sites leaks its password, the others are open too."
        >
          <ul className="space-y-3">
            {reusedPasswords.map(({ entries }) => (
              <li key={entries.map(({ id }) => id).join()} className="border-l-2 pl-4">
                <p className="text-muted-foreground text-xs">
                  Same password in {plural(entries.length, "login")}
                </p>
                <Rows entries={entries} label="Logins that share a password" />
              </li>
            ))}
          </ul>
        </Finding>
      )}
      {shortPasswords.length > 0 && (
        <Finding
          title={`${plural(shortPasswords.length, "login")} with a short password`}
          advice="These passwords have fewer than 12 characters."
        >
          <Rows entries={shortPasswords} label="Logins with a short password" />
        </Finding>
      )}
      {withoutPassword.length > 0 && (
        <Finding
          title={`${plural(withoutPassword.length, "login")} without a password`}
          advice="Add the password, or leave them if the site needs none."
        >
          <Rows entries={withoutPassword} label="Logins without a password" />
        </Finding>
      )}
    </>
  );
}

function Count({ view, children }: { view: View; children: string }) {
  const open = useOpen();
  return (
    <button
      type="button"
      onClick={() => open.view(view)}
      className="rounded-sm font-medium text-primary tabular-nums underline decoration-primary/40 underline-offset-4 outline-none hover:decoration-primary focus-visible:ring-2 focus-visible:ring-ring"
    >
      {children}
    </button>
  );
}

function Facts({ overview }: { overview: Overview }) {
  const { create } = useVaultStore().getState();
  const { logins, notes, favorites, trashed, recent } = overview;
  if (logins + notes + trashed === 0)
    return (
      <>
        <p className="text-muted-foreground">This vault has no entries yet.</p>
        <Button className="mt-5" onClick={() => create("login")}>
          New login
        </Button>
      </>
    );
  return (
    <>
      <p className="text-base leading-7">
        This vault holds <Count view="logins">{plural(logins, "login")}</Count> and{" "}
        <Count view="notes">{plural(notes, "secure note")}</Count>.{" "}
        <Count view="favorites">{plural(favorites, "favorite")}</Count>,{" "}
        <Count view="trash">{`${trashed} in trash`}</Count>.
      </p>
      <div className="mt-8 grid grid-cols-[minmax(0,1fr)] gap-x-12 gap-y-6 @3xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <section aria-labelledby="overview-passwords">
          <h2 id="overview-passwords" className="mb-3 font-semibold text-base">
            Passwords to look at
          </h2>
          <Findings overview={overview} />
          <p className="border-t pt-3 text-muted-foreground text-xs leading-5">
            Compared inside this vault only. LorexisVault is offline and does not look for leaked passwords.
          </p>
        </section>
        <section aria-labelledby="overview-recent">
          <h2 id="overview-recent" className="mb-3 font-semibold text-base">
            Recently changed
          </h2>
          <ul className="border-t pt-2">
            {recent.map((entry) => (
              <EntryRow key={entry.id} entry={entry} aside={relative.format(entry.modified * 1000)} />
            ))}
          </ul>
        </section>
      </div>
    </>
  );
}

export function OverviewPage() {
  const store = useVaultStore();
  const overview = useVault((state) => state.overview);
  const error = useVault((state) => state.overviewError);
  return (
    <main
      aria-label="Overview"
      className="@container relative min-h-0 min-w-0 flex-1 overflow-y-auto [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin] bg-surface"
    >
      <div className="mx-auto max-w-5xl px-6 pt-8 pb-20 @3xl:px-10">
        <h1 className="mb-3 font-semibold text-2xl tracking-tight">Overview</h1>
        {error ? (
          <EmptyState
            icon={TriangleAlertIcon}
            title="The overview could not be loaded"
            actions={
              <Button size="sm" variant="outline" onClick={() => store.getState().refresh()}>
                Try again
              </Button>
            }
          >
            {errorText(error)}
          </EmptyState>
        ) : overview ? (
          <Facts overview={overview} />
        ) : (
          <div role="status" aria-label="Loading overview" className="animate-in space-y-3">
            <Skeleton className="h-5 w-72" />
            <Skeleton className="h-24" />
          </div>
        )}
      </div>
    </main>
  );
}
