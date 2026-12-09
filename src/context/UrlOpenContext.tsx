import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import { listInstalledBrowsers, openUrlInBrowser } from "../api/client";
import { InstalledBrowser } from "../types/network";

interface UrlPromptTarget {
  url: string;
  label?: string;
}

interface UrlOpenContextValue {
  openUrlPrompt: (url: string, label?: string) => void;
}

const UrlOpenContext = createContext<UrlOpenContextValue>({
  openUrlPrompt: () => {},
});

const LAST_BROWSER_KEY = "homesoc.ui.lastBrowserId";
const INCOGNITO_KEY = "homesoc.ui.openIncognito";

export function useUrlOpener() {
  return useContext(UrlOpenContext);
}

async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

export function UrlOpenProvider({ children }: { children: ReactNode }) {
  const [target, setTarget] = useState<UrlPromptTarget | null>(null);
  const [browsers, setBrowsers] = useState<InstalledBrowser[]>([]);
  const [loadingBrowsers, setLoadingBrowsers] = useState(false);
  const [launchingId, setLaunchingId] = useState<string | null>(null);
  const [launchError, setLaunchError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [incognito, setIncognito] = useState<boolean>(() => {
    try {
      return localStorage.getItem(INCOGNITO_KEY) === "true";
    } catch {
      return false;
    }
  });

  const [lastBrowserId, setLastBrowserId] = useState<string>(() => {
    try {
      return localStorage.getItem(LAST_BROWSER_KEY) || "";
    } catch {
      return "";
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem(INCOGNITO_KEY, String(incognito));
    } catch {
      // ignore storage errors
    }
  }, [incognito]);

  const openUrlPrompt = useCallback((url: string, label?: string) => {
    const clean = url.trim();
    if (!clean) return;
    setTarget({ url: clean, label });
    setCopied(false);
    setLaunchError(null);
    setLoadingBrowsers(true);
    void listInstalledBrowsers()
      .then((list) => {
        setBrowsers(list);
      })
      .catch((err) => {
        setBrowsers([
          {
            id: "default",
            name: "System Default Browser",
            exe_path: "",
            supports_incognito: false,
            incognito_flag: "",
          },
        ]);
        setLaunchError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        setLoadingBrowsers(false);
      });
  }, []);

  const closeModal = useCallback(() => {
    setTarget(null);
    setLaunchingId(null);
    setLaunchError(null);
  }, []);

  useEffect(() => {
    if (!target) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeModal();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [target, closeModal]);

  const handleLaunch = async (browser: InstalledBrowser) => {
    if (!target) return;
    setLaunchingId(browser.id);
    setLaunchError(null);
    try {
      await openUrlInBrowser(
        target.url,
        browser.id,
        incognito && browser.supports_incognito
      );
      setLastBrowserId(browser.id);
      try {
        localStorage.setItem(LAST_BROWSER_KEY, browser.id);
      } catch {
        // ignore storage errors
      }
      closeModal();
    } catch (err) {
      setLaunchError(err instanceof Error ? err.message : String(err));
      setLaunchingId(null);
    }
  };

  const handleCopy = async () => {
    if (!target) return;
    const ok = await copyTextToClipboard(target.url);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } else {
      setLaunchError("Clipboard copy failed — select and copy the URL manually.");
    }
  };

  return (
    <UrlOpenContext.Provider value={{ openUrlPrompt }}>
      {children}

      {target && (
        <div
          className="browser-picker-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Open Target URL"
          onClick={closeModal}
        >
          <div
            className="browser-picker-modal"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="browser-picker-head">
              <span>┌─[OPEN_EXTERNAL_TARGET]</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={closeModal}
                aria-label="Close dialog"
              >
                [ESC ×]
              </button>
            </div>

            <div className="browser-picker-body">
              {target.label && (
                <div className="browser-picker-label">{target.label}</div>
              )}

              <div className="browser-picker-url-row">
                <code className="browser-picker-url" title={target.url}>
                  {target.url}
                </code>
                <button
                  type="button"
                  className={`btn btn-sm ${copied ? "btn-primary" : ""}`}
                  onClick={() => void handleCopy()}
                >
                  {copied ? "[✓ COPIED]" : "[⎘ COPY URL]"}
                </button>
              </div>

              <label className="browser-picker-incognito">
                <input
                  type="checkbox"
                  checked={incognito}
                  onChange={(e) => setIncognito(e.target.checked)}
                />
                <span>Open in Incognito / Private window (when supported)</span>
              </label>

              {launchError && (
                <div className="browser-picker-error">[ERR] {launchError}</div>
              )}

              <div className="browser-picker-section-title">
                SELECT BROWSER ({loadingBrowsers ? "SCANNING..." : browsers.length})
              </div>

              <div className="browser-picker-list">
                {browsers.map((b) => {
                  const isLast = b.id === lastBrowserId;
                  const usePrivate = incognito && b.supports_incognito;
                  return (
                    <button
                      key={b.id}
                      type="button"
                      className={`browser-picker-item ${isLast ? "is-last" : ""}`}
                      disabled={launchingId !== null}
                      onClick={() => void handleLaunch(b)}
                    >
                      <span className="browser-picker-name">
                        <span>{b.name}</span>
                        {isLast && <span className="tag">★ LAST</span>}
                        {!b.supports_incognito && incognito && (
                          <span className="muted" style={{ fontSize: 10 }}>
                            (standard only)
                          </span>
                        )}
                      </span>
                      <span className="browser-picker-action">
                        {launchingId === b.id
                          ? "[LAUNCHING...]"
                          : usePrivate
                            ? "[OPEN PRIVATE ↗]"
                            : "[OPEN ↗]"}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      )}
    </UrlOpenContext.Provider>
  );
}
