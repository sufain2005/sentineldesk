"use client";

import React, { createContext, useContext, useEffect, useState } from "react";

type Theme = "light" | "dark";

interface ThemeContextType {
  theme: Theme;
  toggleTheme: () => void;
  setTheme: (theme: Theme) => void;
}

const ThemeContext = createContext<ThemeContextType | undefined>(undefined);

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [theme, setThemeState] = useState<Theme>("dark");
  const [mounted, setMounted] = useState(false);

  const applyTheme = (newTheme: Theme) => {
    const root = document.documentElement;
    if (newTheme === "dark") {
      root.classList.add("dark");
      root.classList.remove("light");
    } else {
      root.classList.remove("dark");
      root.classList.add("light");
    }
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      meta.setAttribute("content", newTheme);
    }
  };

  useEffect(() => {
    try {
      const savedTheme = localStorage.getItem("sentinel_theme") as Theme | null;
      const initialTheme: Theme = savedTheme === "light" ? "light" : "dark";
      setThemeState(initialTheme);
      applyTheme(initialTheme);
    } catch {
      setThemeState("dark");
      applyTheme("dark");
    }

    const onStorage = (e: StorageEvent) => {
      if (e.key === "sentinel_theme") {
        const synced: Theme = e.newValue === "light" ? "light" : "dark";
        setThemeState(synced);
        applyTheme(synced);
      }
    };
    window.addEventListener("storage", onStorage);
    setMounted(true);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const setTheme = (newTheme: Theme) => {
    setThemeState(newTheme);
    localStorage.setItem("sentinel_theme", newTheme);
    applyTheme(newTheme);
  };

  const toggleTheme = () => {
    const nextTheme: Theme = theme === "dark" ? "light" : "dark";
    setTheme(nextTheme);
  };

  // Avoid hydration mismatch by rendering default structure until mounted
  return (
    <ThemeContext.Provider value={{ theme, toggleTheme, setTheme }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme() {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error("useTheme must be used within a ThemeProvider");
  }
  return context;
}
