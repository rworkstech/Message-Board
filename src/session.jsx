// Holds the logged-in user's private keys in memory only (see user-keys-writeup.md).
//
// The keys are non-extractable CryptoKeys: page scripts can use them but can't read their bytes.
// They are never written to localStorage, sessionStorage, or IndexedDB, so they are gone when
// the tab is closed or reloaded, and the user loads the key file again.

import { createContext, useCallback, useContext, useMemo, useState } from "react";
import { logout as apiLogout } from "./api.js";

const SessionContext = createContext(null);

export function SessionProvider({ children }) {
  const [session, setSession] = useState(null); // { username, encryptKey, signKey }

  const logout = useCallback(async () => {
    setSession(null);
    try {
      await apiLogout();
    } catch {
      // The keys are already gone from this page; the server session expires on its own.
    }
  }, []);

  const value = useMemo(() => ({ session, setSession, logout }), [session, logout]);
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession() {
  return useContext(SessionContext);
}
