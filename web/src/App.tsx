import { useEffect, useState } from "react";
import { Button, Modal, Spinner } from "@arevei/ui";
import { acceptInvite, declineInvite, errorMessage, useApp } from "./lib/app";
import { toast } from "./lib/toast";
import { Toaster } from "./components/Toaster";
import { AuthScreen } from "./screens/Auth";
import { UnlockScreen } from "./screens/Unlock";
import { PendingScreen } from "./screens/Pending";
import { LinkActionScreen, linkAction } from "./screens/Recovery";
import { VaultShell } from "./screens/VaultShell";

export function App() {
  const { phase, session } = useApp();
  const [personalOnly, setPersonalOnly] = useState(false);
  // An emailed recovery link (token in the URL fragment) takes over whatever state the app is in.
  const [action, setAction] = useState(linkAction);

  useEffect(() => {
    document.title = phase === "unlocked" ? "Arevei Vault" : phase === "locked" ? "Locked · Arevei Vault" : "Arevei Vault";
  }, [phase]);

  let body;
  if (phase === "boot") {
    body = (
      <div className="flex h-full items-center justify-center">
        <Spinner />
      </div>
    );
  } else if (action) {
    body = <LinkActionScreen action={action} onDone={() => setAction(null)} />;
  } else if (phase === "signed_out") {
    body = <AuthScreen />;
  } else if (phase === "locked") {
    body = <UnlockScreen />;
  } else if (session?.status === "pending_approval" && !personalOnly) {
    body = <PendingScreen onContinue={() => setPersonalOnly(true)} />;
  } else {
    body = <VaultShell />;
  }

  return (
    <>
      {body}
      {phase === "unlocked" && !action ? <JoinTeamDialog /> : null}
      <Toaster />
    </>
  );
}

/**
 * An existing account opened a team invitation. Joining moves the account into that team's
 * organization, so it is never done without asking.
 */
function JoinTeamDialog() {
  const { invite, session } = useApp();
  const [busy, setBusy] = useState(false);
  const join = async () => {
    setBusy(true);
    try {
      await acceptInvite();
      toast.info("You joined the team. An administrator now approves your account.", 10_000);
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={!!invite}
      onClose={declineInvite}
      title="Join this team?"
      testId="join-team"
      footer={
        <>
          <Button onClick={declineInvite} disabled={busy} data-testid="join-team-decline">
            Not now
          </Button>
          <Button variant="primary" loading={busy} onClick={() => void join()} data-testid="join-team-accept">
            Join with this account
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-[13px] text-muted">
        <p>
          You were invited to a team on Arevei Vault. <strong className="text-fg">{session?.email}</strong> will become a member of it.
        </p>
        <ul className="list-disc space-y-1.5 pl-5">
          <li>Your Personal Vault and everything in it come with you and stay private: nobody in the team can read them.</li>
          <li>Projects you created come with you too, with their passwords. Their client folders do not: an administrator can put the projects under a client again.</li>
          <li>Items you have shared, and items shared with you, stay as they are.</li>
          <li>An administrator of the team approves your account. Until then you see only your Personal Vault.</li>
          <li>The team's administrators manage its members. They can remove an account from the team, which also closes its access to Arevei Vault.</li>
        </ul>
      </div>
    </Modal>
  );
}
