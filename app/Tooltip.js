"use client";
import { useEffect, useState } from "react";

// One tooltip for the whole page. Any element with data-tip (label) and
// data-tip-value (the number) shows it on hover and on keyboard focus.
export default function Tooltip() {
  const [tip, setTip] = useState(null);

  useEffect(() => {
    const find = (e) => (e.target instanceof Element ? e.target.closest("[data-tip]") : null);
    const show = (el, x, y) => setTip({ label: el.dataset.tip, value: el.dataset.tipValue || "", x, y });
    const move = (e) => { const el = find(e); el ? show(el, e.clientX, e.clientY) : setTip(null); };
    const focus = (e) => {
      const el = find(e);
      if (!el) return;
      const r = el.getBoundingClientRect();
      show(el, r.left + r.width / 2, r.top);
    };
    const hide = () => setTip(null);
    document.addEventListener("pointermove", move);
    document.addEventListener("focusin", focus);
    document.addEventListener("focusout", hide);
    document.addEventListener("scroll", hide, true);
    return () => {
      document.removeEventListener("pointermove", move);
      document.removeEventListener("focusin", focus);
      document.removeEventListener("focusout", hide);
      document.removeEventListener("scroll", hide, true);
    };
  }, []);

  if (!tip) return null;
  const left = Math.min(Math.max(tip.x, 110), (typeof window !== "undefined" ? window.innerWidth : 1200) - 110);
  return (
    <div className="tooltip" role="tooltip" style={{ left, top: tip.y }}>
      {tip.value && <strong>{tip.value}</strong>}
      <span>{tip.label}</span>
    </div>
  );
}
