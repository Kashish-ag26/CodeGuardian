"use client";

import { useRouter } from "next/navigation";
import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api, onUnauthorized, setAccessToken, setSessionBootstrap } from "@/lib/api";
import type { AuthUser } from "@/types";

interface AuthContextValue {
  user: AuthUser | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<AuthUser>;
  register: (email: string, password: string) => Promise<AuthUser>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    onUnauthorized(() => {
      setAccessToken(null);
      if (active) setUser(null);
    });
    const bootstrap = api
      .authSession()
      .then((res) => {
        if (!active) return;
        if (res.authenticated && res.user && res.access_token) {
          setAccessToken(res.access_token);
          setUser(res.user);
        } else {
          setAccessToken(null);
          setUser(null);
        }
      })
      .catch(() => {
        if (!active) return;
        setAccessToken(null);
        setUser(null);
      })
      .finally(() => {
        setSessionBootstrap(null);
        if (active) setLoading(false);
      });
    setSessionBootstrap(bootstrap);

    return () => {
      active = false;
      setSessionBootstrap(null);
      onUnauthorized(null);
    };
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    setAccessToken(null);
    setUser(null);
    const res = await api.authLogin(email, password);
    setAccessToken(res.access_token);
    setUser(res.user);
    return res.user;
  }, []);

  const register = useCallback(async (email: string, password: string) => {
    setAccessToken(null);
    setUser(null);
    const res = await api.authRegister(email, password);
    setAccessToken(res.access_token);
    setUser(res.user);
    return res.user;
  }, []);

  const logout = useCallback(async () => {
    // Synchronously clear all client identity & in-memory token before awaiting network call
    setAccessToken(null);
    setUser(null);
    try {
      await api.authLogout();
    } catch {
      // ignore network error; local session is already cleared
    }
    router.replace("/login");
  }, [router]);

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
