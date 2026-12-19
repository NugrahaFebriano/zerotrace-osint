"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";

export type Lang = "en" | "id";

const STORAGE_KEY = "zerotrace.lang.v1";

interface LangContextValue {
  lang: Lang;
  setLang: (next: Lang) => void;
  t: (en: string, id: string) => string;
}

const LangContext = createContext<LangContextValue>({
  lang: "en",
  setLang: () => {},
  t: (en) => en,
});

export function LanguageProvider({ children }: { children: ReactNode }) {
  // Default to English ("en") for international DoraHacks & Terminal 3 judges
  const [lang, setLangState] = useState<Lang>("en");

  useEffect(() => {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "id") {
      setLangState(saved);
    } else if (typeof navigator !== "undefined" && navigator.language?.toLowerCase().startsWith("id")) {
      setLangState("id");
    }
  }, []);

  const setLang = useCallback((next: Lang) => {
    setLangState(next);
    localStorage.setItem(STORAGE_KEY, next);
  }, []);

  const t = useCallback(
    (en: string, id: string) => (lang === "id" ? id : en),
    [lang]
  );

  return (
    <LangContext.Provider value={{ lang, setLang, t }}>
      {children}
    </LangContext.Provider>
  );
}

export function useLang() {
  return useContext(LangContext);
}

export function LangSwitcher() {
  const { lang, setLang } = useLang();
  return (
    <div
      className="inline-flex items-center rounded border border-line-2 bg-bg overflow-hidden mono text-[11px]"
      role="group"
      aria-label="Language switcher"
    >
      {(["en", "id"] as const).map((code) => (
        <button
          key={code}
          type="button"
          aria-pressed={lang === code}
          onClick={() => setLang(code)}
          className={`min-h-[44px] min-w-[40px] sm:min-h-[30px] sm:min-w-[34px] px-2.5 py-1.5 font-semibold uppercase cursor-pointer transition-colors ${
            lang === code
              ? "bg-ok text-black"
              : "text-muted hover:text-text"
          }`}
        >
          {code}
        </button>
      ))}
    </div>
  );
}
