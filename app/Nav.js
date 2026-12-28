"use client";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";

const LINKS = [["/", "Overview"], ["/upload", "Add data"]];

const isDark = () => {
  const t = document.documentElement.dataset.theme;
  return t ? t === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
};

export default function Nav() {
  const path = usePathname();
  const [dark, setDark] = useState(null);

  useEffect(() => setDark(isDark()), []);

  function toggle() {
    const next = isDark() ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("theme", next); } catch {}
    setDark(next === "dark");
  }

  return (
    <header className="appbar">
      <div className="appbar-inner">
        <a href="/" className="brand" aria-label="MASVS Monitor, home">
          <span className="brand-mark" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24">
              <path d="M12 2.5 4.5 5.4v5.8c0 4.7 3.2 8.8 7.5 10.3 4.3-1.5 7.5-5.6 7.5-10.3V5.4Z" fill="#fff" />
              <path d="m8.7 12.1 2.2 2.2 4.4-4.6" fill="none" stroke="#3a3aaf" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </span>
          <span className="brand-name">MASVS Monitor</span>
        </a>

        <nav aria-label="Main">
          {LINKS.map(([href, label]) => (
            <a key={href} href={href} aria-current={path === href ? "page" : undefined}>{label}</a>
          ))}
        </nav>

        <div className="appbar-actions">
          <button type="button" className="icon-btn" onClick={toggle} aria-label={dark ? "Use light appearance" : "Use dark appearance"} title="Appearance">
            {dark ? (
              <svg width="17" height="17" viewBox="0 0 24 24" aria-hidden="true">
                <circle cx="12" cy="12" r="4.2" fill="currentColor" />
                <path d="M12 2.5v2.2M12 19.3v2.2M2.5 12h2.2M19.3 12h2.2M5.3 5.3l1.6 1.6M17.1 17.1l1.6 1.6M5.3 18.7l1.6-1.6M17.1 6.9l1.6-1.6" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
              </svg>
            ) : (
              <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true"><path d="M20.5 14.6A8.5 8.5 0 0 1 9.4 3.5a8.5 8.5 0 1 0 11.1 11.1Z" fill="currentColor" /></svg>
            )}
          </button>
          <a href="/api/report" className="pill-btn" target="_blank" rel="noopener" title="PDF report, made by the Python function">
            <svg width="13" height="13" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v11m0 0-4.5-4.5M12 15l4.5-4.5M5 20h14" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" /></svg>
            Report
          </a>
        </div>
      </div>
    </header>
  );
}
