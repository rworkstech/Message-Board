// Holds the logged-in user's private keys in memory only (see user-keys-writeup.md).
//
// The keys are non-extractable CryptoKeys: page scripts can use them but can't read their bytes.
// They are never written to localStorage, sessionStorage, or IndexedDB, so they are gone when
// the tab is closed or reloaded, and the user loads the key file again.
//
// Components get { session, login, logout } and nothing else. There is no public setter:
// login() only accepts keys that pass makeSession's checks, and the session it stores is
// frozen, so no component can put an extractable key or a different username in it.

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { logout as apiLogout } from "./api.js";
import { makeSession } from "./keys.js";

const SessionContext = createContext(null);

export function SessionProvider({ children }) {
  const [session, setSession] = useState(null); // frozen { username, encryptKey, signKey }

  // Throws (and changes nothing) if the keys aren't valid session keys.
  const login = useCallback((keys) => {
    setSession(makeSession(keys));
  }, []);

  const logout = useCallback(async () => {
    setSession(null);
    try {
      await apiLogout();
    } catch {
      // The keys are already gone from this page; the server session expires on its own.
    }
  }, []);

  const value = useMemo(() => ({ session, login, logout }), [session, login, logout]);
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession() {
  return useContext(SessionContext);
}

/**
 * Shown by pages that need the private keys when there is no session. The keys only live in
 * memory, so after a reload they're gone. This also ends the server session, so the user isn't
 * left logged in without their keys.
 */
export function LoginRequired() {
  useEffect(() => {
    apiLogout().catch(() => {});
  }, []);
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

/**
 * Returns a function for API errors. If the server session has ended (401), it drops the keys
 * too, goes to the login page, and returns true. Otherwise it returns false.
 */
export function useAuthErrorHandler() {
  const { logout } = useSession();
  const navigate = useNavigate();
  return useCallback(
    (err) => {
      if (err?.status !== 401) return false;
      logout();
      navigate("/login", { replace: true, state: { notice: err.message } });
      return true;
    },
    [logout, navigate]
  );
}
