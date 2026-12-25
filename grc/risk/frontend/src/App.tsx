import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { NavLink, Route, Routes, useLocation, Link } from "react-router";
import { AlarmClock, BookOpen, Bot, Boxes, ClipboardCheck, Coins, FileText, FlaskConical, GitCompareArrows, Gauge, History, Landmark, LifeBuoy, Link2, ListChecks, LogOut, Menu, MessageCircleQuestion, Route as Path, Scale, ScrollText, ShieldAlert, ShieldCheck, Siren, Split, Store, Timer, TriangleAlert, type LucideIcon } from "lucide-react";
import { api, useGet } from "./lib/api";
import { SessionContext } from "./lib/session";
import { Empty, Load, Page } from "./ui/basic";
import { Boundary } from "./ui/Boundary";
import { Login } from "./pages/Login";

const Overview = lazy(() => import("./pages/Overview"));
const Risks = lazy(() => import("./pages/Risks"));
const RiskDetail = lazy(() => import("./pages/RiskDetail"));
const Assess = lazy(() => import("./pages/Assess"));
const Threats = lazy(() => import("./pages/Threats"));
const RiskHistory = lazy(() => import("./pages/RiskHistory"));
const Treatments = lazy(() => import("./pages/Treatments"));
const Optimizer = lazy(() => import("./pages/Optimizer"));
const Approvals = lazy(() => import("./pages/Approvals"));
const Bia = lazy(() => import("./pages/Bia"));
const Recovery = lazy(() => import("./pages/Recovery"));
const Vendors = lazy(() => import("./pages/Vendors"));
const Breaches = lazy(() => import("./pages/Breaches"));
const Incidents = lazy(() => import("./pages/Incidents"));
const Reviews = lazy(() => import("./pages/Reviews"));
const Controls = lazy(() => import("./pages/Controls"));
const ComplianceScreen = lazy(() => import("./pages/ComplianceScreen"));

const NAV: [string, [string, string, LucideIcon][]][] = [
  ["", [["/", "Risk overview", Gauge]]],
  ["Risk", [["/risks", "Assets and risks", Boxes], ["/assess", "Risk assessment", ClipboardCheck], ["/threats", "Threat modeling", ShieldAlert], ["/history", "Risk history", History]]],
  ["Treatment", [["/treatments", "Risk treatment", ShieldCheck], ["/optimizer", "Budget optimization", Coins], ["/approvals", "Approvals", Scale]]],
  ["Continuity", [["/bia", "Business impact", Timer], ["/recovery", "Recovery planning", LifeBuoy], ["/vendors", "Vendor SLAs", Store]]],
  ["Response", [["/incidents", "Incidents", Siren], ["/breaches", "Breach notification", AlarmClock], ["/reviews", "After-action reports", FileText]]],
  ["Compliance", [["/controls", "Controls and risks", Link2], ["/compliance", "Compliance overview", Landmark], ["/compliance/knowledge", "Knowledge base", BookOpen], ["/compliance/mappings", "Mappings", GitCompareArrows], ["/compliance/gaps", "Gaps and drift", TriangleAlert], ["/compliance/policies", "Policies", ScrollText], ["/compliance/trace", "Traceability", Path], ["/compliance/conflicts", "Conflicts", Split], ["/compliance/ai", "AI models", Bot], ["/compliance/risk", "Risks seen by compliance", ListChecks], ["/compliance/ask", "Ask", MessageCircleQuestion]]],
];

export function App() {
  const session = useGet<{ role: string }>("session");
  const client = useQueryClient();
  const [out, setOut] = useState(false);
  useEffect(() => {
    const end = () => { setOut(true); client.clear(); };
    window.addEventListener("grc:signed-out", end);
    return () => window.removeEventListener("grc:signed-out", end);
  }, [client]);

  if (out || session.error?.status === 401) {
    return <Login ended={out} onDone={() => { client.clear(); setOut(false); void session.refetch(); }} />;
  }
  if (!session.data) return <main><Load query={session}>{() => null}</Load></main>;
  return <Shell role={session.data.role} onOut={() => { client.clear(); void session.refetch(); }} />;
}

function Shell({ role, onOut }: { role: string; onOut: () => void }) {
  const [open, setOpen] = useState(false);
  const main = useRef<HTMLElement>(null);
  const first = useRef(true);
  const { pathname } = useLocation();
  useEffect(() => {
    setOpen(false);
    window.scrollTo(0, 0);
    // Keyboard and screen reader users start at the new page, not in the old menu.
    if (!first.current) main.current?.focus({ preventScroll: true });
    first.current = false;
  }, [pathname]);
  return (
    <SessionContext.Provider value={role}>
      <div className="shell" onKeyDown={(e) => { if (e.key === "Escape") setOpen(false); }}>
        <nav id="menu" className={`side ${open ? "open" : ""}`} aria-label="Main" >
          <div className="brand"><img src="/app/favicon.svg" alt="" /><div>GRC Platform<span>Risk and compliance</span></div></div>
          {NAV.map(([group, links]) => <div key={group}>{group && <h2>{group}</h2>}{links.map(([to, text, Icon]) => <NavLink key={to} to={to} end={to === "/" || to === "/compliance"}><Icon size={17} aria-hidden />{text}</NavLink>)}</div>)}
        </nav>
        <div>
          <div className="top">
            <button className="icon-btn menu-btn" aria-label="Menu" aria-expanded={open} aria-controls="menu" onClick={(e) => { e.stopPropagation(); setOpen(!open); }}><Menu /></button>
            <span className="synthetic" title="All assets, people, costs and incidents are invented (SRS A-01)"><FlaskConical size={15} aria-hidden /> Synthetic demo data</span>
            <div className="right"><span className="who">Signed in as <strong>{role === "ciso" ? "CISO" : "Admin"}</strong></span>
              <button className="btn small" onClick={async () => { await api("session", { method: "DELETE" }).catch(() => {}); onOut(); }}><LogOut size={15} aria-hidden /> Sign out</button></div>
          </div>
          <main ref={main} tabIndex={-1} onClick={() => open && setOpen(false)}>
            <Boundary key={pathname.startsWith("/compliance") ? "/compliance" : pathname}><Suspense fallback={<div className="skeleton" role="status" aria-label="Loading"><i /><i /><i /></div>}>
              <Routes>
                <Route index element={<Overview />} />
                <Route path="risks" element={<Risks />} />
                <Route path="risks/:id" element={<RiskDetail />} />
                <Route path="assess" element={<Assess />} />
                <Route path="threats" element={<Threats />} />
                <Route path="history" element={<RiskHistory />} />
                <Route path="treatments" element={<Treatments />} />
                <Route path="optimizer" element={<Optimizer />} />
                <Route path="approvals" element={<Approvals />} />
                <Route path="bia" element={<Bia />} />
                <Route path="recovery" element={<Recovery />} />
                <Route path="vendors" element={<Vendors />} />
                <Route path="breaches" element={<Breaches />} />
                <Route path="incidents" element={<Incidents />} />
                <Route path="reviews" element={<Reviews />} />
                <Route path="reviews/:id" element={<Reviews />} />
                <Route path="controls" element={<Controls />} />
                <Route path="compliance/*" element={<ComplianceScreen />} />
                <Route path="*" element={<Page title="Page not found"><Empty title="There is no page at this address"><Link className="btn" to="/">Go to the overview</Link></Empty></Page>} />
              </Routes>
            </Suspense></Boundary>
          </main>
        </div>
      </div>
    </SessionContext.Provider>
  );
}
