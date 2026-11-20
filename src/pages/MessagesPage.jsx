import { useEffect, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { fetchMyMessages, logout as apiLogout } from "../api.js";
import { useSession } from "../session.jsx";

export default function MessagesPage() {
  const { session, logout } = useSession();
  const navigate = useNavigate();
  const [messages, setMessages] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!session) {
      // The keys only live in memory, so after a reload they're gone. End the server session
      // too, so the user isn't left logged in without their keys.
      apiLogout().catch(() => {});
      return;
    }
    let cancelled = false;
    fetchMyMessages()
      .then((list) => !cancelled && setMessages(list))
      .catch((err) => {
        if (cancelled) return;
        if (err.status === 401) {
          // The server session expired, so drop the keys from memory too.
          logout();
          navigate("/login", { replace: true, state: { notice: err.message } });
        } else {
          setError(err.message);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [session, logout, navigate]);

  if (!session) {
    return (
      <Navigate
        to="/login"
        replace
        state={{
          notice:
            "Your private keys are kept only in this page's memory, so they're cleared when the page reloads. Please log in again.",
        }}
      />
    );
  }

  async function handleLogout() {
    await logout();
    navigate("/login");
  }

  return (
    <section>
      <h2>My messages</h2>
      <p>
        Logged in as <code>{session.username}</code>.
      </p>
      {error && <p className="error">{error}</p>}
      {messages === null && !error && <p className="hint">Loading…</p>}
      {messages?.length === 0 && <p className="hint">You don't have any messages yet.</p>}
      <button type="button" onClick={handleLogout}>
        Log out
      </button>
    </section>
  );
}
