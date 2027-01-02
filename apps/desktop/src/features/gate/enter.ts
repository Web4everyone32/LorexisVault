import { api, type SessionView, toAppError } from "@/lib/contract";
import { useSession } from "@/state/session";

/**
 * Run a command that changes the session and store its answer. If the service locked
 * while the command ran, its answer may describe a session that has already
 * ended, so ask again instead of trusting it. Returns the session that is now
 * current, or null if the user cancelled.
 */
export async function enter(work: () => Promise<SessionView | null>): Promise<SessionView | null> {
  const before = useSession.getState().session;
  try {
    const view = await work();
    if (!view) return null;
    if (useSession.getState().session === before) {
      useSession.getState().setSession(view);
      return view;
    }
  } catch (error) {
    if (toAppError(error).code !== "locked") throw error;
    await refresh();
    throw error;
  }
  return refresh();
}

/** Take the session from the service, keeping the reason for the last lock. */
async function refresh(): Promise<SessionView> {
  // A lock can also arrive while this answer is on its way.
  for (;;) {
    const before = useSession.getState().session;
    const session = await api.session();
    if (useSession.getState().session !== before) continue;
    if (session.phase === "locked") useSession.setState({ session });
    else useSession.getState().setSession(session);
    return session;
  }
}
