import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useLocation, useNavigate } from "react-router";
import { ApiError } from "../lib/api";
import { Problem } from "../ui/basic";

/** The pages of the compliance part, passed on by our service. They keep their own code; this
 *  frame gives them our menu. Links inside the frame also move the menu and the address. */
export default function ComplianceScreen() {
  const place = useLocation();
  const go = useNavigate();
  const client = useQueryClient();
  const frame = useRef<HTMLIFrameElement>(null);
  const watcher = useRef<ResizeObserver>(undefined);
  const [waiting, setWaiting] = useState(true);
  const [failed, setFailed] = useState(false);
  const open = () => {
    setFailed(false);
    setWaiting(true);
    frame.current!.contentWindow!.location.replace(place.pathname + place.search);
  };

  useEffect(() => {
    if (!place.state?.fromFrame || waiting) open();
  }, [place.key]);
  useEffect(() => () => watcher.current?.disconnect(), []);

  const loaded = () => {
    let inside: Document | null = null;
    try { inside = frame.current?.contentDocument ?? null; } catch { /* handled below */ }
    if (!inside) { setWaiting(false); setFailed(true); return; } // the browser's own error page: our service is off
    const at = frame.current?.contentWindow?.location.pathname.replace(/\/$/, "") ?? "";
    if (!at.startsWith("/compliance")) return;
    document.title = `${inside.querySelector("h1")?.textContent ?? "Compliance"} · GRC Platform`;
    const fit = () => { if (frame.current) frame.current.style.height = `${Math.ceil(inside.body.getBoundingClientRect().height) + 24}px`; };
    setWaiting(false);
    watcher.current?.disconnect();
    watcher.current = new ResizeObserver(fit);
    watcher.current.observe(inside.body);
    window.scrollTo(0, 0);
    if (at !== place.pathname.replace(/\/$/, "")) go(at, { replace: true, state: { fromFrame: true } });
    void client.invalidateQueries({ queryKey: ["session"] }); // an ended session goes back to the sign-in
  };

  return (
    <>
      {waiting && <div className="skeleton" role="status" aria-label="Loading"><i /><i /><i /></div>}
      {failed && <Problem error={new ApiError(0, "The GRC service did not answer. Check that it is running, then try again.")} retry={open} />}
      <iframe ref={frame} className={`frame ${waiting || failed ? "waiting" : ""}`} title="Compliance page" onLoad={loaded} />
    </>
  );
}
