import {
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";

interface TuiTooltipProps {
  title: string;
  body: string;
  note?: string;
  children: ReactNode;
  className?: string;
  underline?: boolean;
  block?: boolean;
}

export function TuiTooltip({
  title,
  body,
  note,
  children,
  className = "",
  underline = false,
  block = false,
}: TuiTooltipProps) {
  const anchorRef = useRef<HTMLSpanElement | null>(null);
  const tipRef = useRef<HTMLDivElement | null>(null);
  const timerRef = useRef<number | null>(null);

  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{ top: number; left: number; ready: boolean }>({
    top: -9999,
    left: -9999,
    ready: false,
  });

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const hide = useCallback(() => {
    clearTimer();
    setOpen(false);
    setCoords((prev) => (prev.ready ? { ...prev, ready: false } : prev));
  }, [clearTimer]);

  const show = useCallback(() => {
    clearTimer();
    timerRef.current = window.setTimeout(() => {
      setOpen(true);
    }, 140);
  }, [clearTimer]);

  useEffect(() => {
    if (!open) return;
    const onScrollOrDown = () => hide();
    window.addEventListener("scroll", onScrollOrDown, true);
    window.addEventListener("pointerdown", onScrollOrDown, true);
    return () => {
      window.removeEventListener("scroll", onScrollOrDown, true);
      window.removeEventListener("pointerdown", onScrollOrDown, true);
    };
  }, [open, hide]);

  useEffect(() => () => clearTimer(), [clearTimer]);

  useLayoutEffect(() => {
    if (!open || !anchorRef.current || !tipRef.current) return;
    const anchorRect = anchorRef.current.getBoundingClientRect();
    const tipRect = tipRef.current.getBoundingClientRect();
    const pad = 10;
    const gap = 8;

    let top = anchorRect.top - tipRect.height - gap;
    if (top < pad) {
      top = anchorRect.bottom + gap;
    }
    if (top + tipRect.height > window.innerHeight - pad) {
      top = Math.max(pad, window.innerHeight - tipRect.height - pad);
    }

    let left = anchorRect.left + anchorRect.width / 2 - tipRect.width / 2;
    left = Math.max(pad, Math.min(left, window.innerWidth - tipRect.width - pad));

    setCoords({ top: Math.round(top), left: Math.round(left), ready: true });
  }, [open, title, body, note]);

  const classes = [
    block ? "tip-anchor-block" : "tip-anchor",
    underline ? "tip-underline" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <>
      <span
        ref={anchorRef}
        className={classes}
        onMouseEnter={show}
        onMouseLeave={hide}
      >
        {children}
      </span>

      {open &&
        createPortal(
          <div
            ref={tipRef}
            className="tui-tooltip"
            role="tooltip"
            style={{
              top: `${coords.top}px`,
              left: `${coords.left}px`,
              opacity: coords.ready ? 1 : 0,
            }}
          >
            <div className="tui-tooltip-head">[INFO // {title}]</div>
            <div className="tui-tooltip-body">{body}</div>
            {note && <div className="tui-tooltip-note">&gt; {note}</div>}
          </div>,
          document.body
        )}
    </>
  );
}
