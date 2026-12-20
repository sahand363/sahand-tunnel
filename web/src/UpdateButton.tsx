import { useEffect, useRef, useState } from "react";
import { Download, RefreshCw, X } from "lucide-react";

type UpdateStatus = {
  current: string;
  channel: string;
  latest: string;
  update_available: boolean;
  checked_at?: string;
  error?: string;
  running: boolean;
  started_at?: string;
  can_update: boolean;
};

type Phase = "idle" | "starting" | "updating" | "done" | "failed";

const POLL_MS = 3000;
const UPDATE_TIMEOUT_MS = 6 * 60 * 1000;

// Top-bar button that checks GitHub for a newer build and runs the installer's
// update (sahand-tunnel-update) on this server. While the service restarts the
// panel polls /api/v1/health until it answers with a different version, then
// reloads the page.
export default function UpdateButton() {
  const [open, setOpen] = useState(false);
  const [status, setStatus] = useState<UpdateStatus | null>(null);
  const [checking, setChecking] = useState(false);
  const [phase, setPhase] = useState<Phase>("idle");
  const [message, setMessage] = useState("");
  const pollRef = useRef<number | null>(null);

  async function check(refresh: boolean) {
    setChecking(true);
    try {
      const res = await fetch(`/api/v1/update${refresh ? "?refresh=1" : ""}`);
      if (res.status === 401) {
        window.location.href = "/login";
        return;
      }
      if (!res.ok) throw new Error(await res.text());
      const data: UpdateStatus = await res.json();
      setStatus(data);
      if (data.running && phase === "idle") {
        setPhase("updating");
        startPolling(data.current);
      }
    } catch (err) {
      setStatus((prev) =>
        prev
          ? { ...prev, error: String(err) }
          : null
      );
      setMessage(`Update check failed: ${String(err)}`);
    } finally {
      setChecking(false);
    }
  }

  useEffect(() => {
    void check(false);
    return () => {
      if (pollRef.current) window.clearInterval(pollRef.current);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function startPolling(fromVersion: string) {
    if (pollRef.current) window.clearInterval(pollRef.current);
    const started = Date.now();
    pollRef.current = window.setInterval(async () => {
      if (Date.now() - started > UPDATE_TIMEOUT_MS) {
        if (pollRef.current) window.clearInterval(pollRef.current);
        setPhase("failed");
        setMessage(
          "The update did not finish within 6 minutes. Check it over SSH: sudo journalctl -u 'sahand-tunnel-update-*' -n 80"
        );
        return;
      }
      try {
        const res = await fetch("/api/v1/health", { cache: "no-store" });
        if (!res.ok) return;
        const data = await res.json();
        if (data.version && data.version !== fromVersion) {
          if (pollRef.current) window.clearInterval(pollRef.current);
          setPhase("done");
          setMessage(`Updated to ${data.version}. Reloading…`);
          window.setTimeout(() => window.location.reload(), 1500);
        }
      } catch {
        // the service is restarting; keep waiting
      }
    }, POLL_MS);
  }

  async function runUpdate() {
    if (!status) return;
    const target = status.latest || "the latest build";
    if (
      !window.confirm(
        `Update Sahand Tunnel from ${status.current} to ${target}?\n\n` +
          "The service restarts, so active tunnels drop for a few seconds. " +
          "Update the other server (Master/Agent) too, so both run the same version."
      )
    ) {
      return;
    }
    setPhase("starting");
    setMessage("");
    try {
      const res = await fetch("/api/v1/update", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ channel: status.channel || "auto" }),
      });
      if (!res.ok) throw new Error((await res.text()).trim());
      setPhase("updating");
      setMessage("Downloading and installing… the panel reloads when the new version is running.");
      startPolling(status.current);
    } catch (err) {
      setPhase("failed");
      setMessage(`Could not start the update: ${String(err)}`);
    }
  }

  const busy = phase === "starting" || phase === "updating";
  const hasUpdate = !!status?.update_available;

  return (
    <>
      <button
        className="icon-button theme-button update-button"
        onClick={() => setOpen(true)}
        aria-label="Update"
        title={hasUpdate ? `Update available: ${status?.latest}` : "Check for updates"}
      >
        <Download size={17} />
        {(hasUpdate || busy) && <span className={`update-dot${busy ? " busy" : ""}`} />}
      </button>

      {open && (
        <div className="update-backdrop" onClick={() => !busy && setOpen(false)}>
          <div className="update-card" onClick={(e) => e.stopPropagation()}>
            <div className="update-head">
              <div className="update-title">
                <Download size={18} />
                <span>Update</span>
              </div>
              <button
                type="button"
                className="icon-button"
                onClick={() => setOpen(false)}
                disabled={busy}
                title="Close"
              >
                <X size={16} />
              </button>
            </div>

            <div className="update-rows">
              <div className="update-row">
                <span>Installed</span>
                <strong>{status?.current || "…"}</strong>
              </div>
              <div className="update-row">
                <span>Newest on GitHub</span>
                <strong>{status?.latest || (checking ? "checking…" : "unknown")}</strong>
              </div>
              <div className="update-row">
                <span>Channel</span>
                <strong>{status?.channel || "—"}</strong>
              </div>
            </div>

            {status?.error && <div className="update-note warn">{status.error}</div>}
            {status && !status.error && !hasUpdate && phase === "idle" && (
              <div className="update-note ok">You are running the newest version.</div>
            )}
            {status && !status.can_update && (
              <div className="update-note warn">
                The update helper is missing on this server. Run the installer once over SSH.
              </div>
            )}
            {message && (
              <div className={`update-note ${phase === "failed" ? "warn" : "ok"}`}>{message}</div>
            )}

            <div className="update-actions">
              <button
                type="button"
                className="next-method-btn"
                onClick={() => check(true)}
                disabled={checking || busy}
              >
                <RefreshCw size={14} className={checking ? "spin" : ""} />
                <span>Check again</span>
              </button>
              <button
                type="button"
                className="next-method-btn update-primary"
                onClick={runUpdate}
                disabled={busy || !status?.can_update}
                title={
                  hasUpdate
                    ? `Install ${status?.latest}`
                    : "Reinstall the newest build (also works when GitHub could not be checked)"
                }
              >
                <Download size={14} />
                <span>{busy ? "Updating…" : hasUpdate ? "Update now" : "Reinstall latest"}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
