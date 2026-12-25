import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Plus } from "lucide-react";
import { useSend, useGet } from "../lib/api";
import { STRIDE, useAssets, useLevels, useRisks } from "../lib/data";
import { day, label, minutes } from "../lib/format";
import type { Asset, Risk, S } from "../lib/types";
import { Dialog, Empty, Facts, Level, Load, Page, Panel, State, Tabs } from "../ui/basic";
import { Bars } from "../ui/Charts";
import { Form } from "../ui/Form";
import { Table } from "../ui/Table";

const TIER = ["", "1, mission-critical", "2, high", "3, medium", "4, low"];

export function NewRisk({ onClose, asset, stride, title }: { onClose: () => void; asset?: string; stride?: string; title?: string }) {
  const assets = useAssets();
  const send = useSend<Risk>("Risk added");
  const go = useNavigate();
  return (
    <Dialog title="Add a risk" onClose={onClose}>
      <Load query={assets}>{(rows) => (
        <Form submit="Add risk" busy={send.isPending} error={send.error} onCancel={onClose} initial={{ asset_id: asset, stride, title }}
          onSubmit={(body) => send.mutate({ path: "risks", body }, { onSuccess: (r) => { onClose(); go(`/risks/${r.risk_id}`); } })}
          fields={[
            { name: "asset_id", label: "Asset", type: "select", options: rows.map((a) => [a.asset_id, a.hostname]) },
            { name: "stride", label: "STRIDE category", type: "select", optional: true, options: STRIDE.map((s) => [s, label(s)]), hint: "Verified findings with the same asset and category are linked by themselves" },
            { name: "title", label: "What could happen?", type: "text" },
            { name: "risk_owner", label: "Risk owner", optional: true, hint: "Empty: the owner of the asset" },
            { name: "description", label: "Description", type: "long" },
          ]} />)}</Load>
    </Dialog>);
}

export default function Risks() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") === "assets" ? "assets" : "risks";
  const [adding, setAdding] = useState(params.get("new") === "1");
  const [asset, setAsset] = useState<Asset | null>(null);
  const risks = useRisks();
  const assets = useAssets();
  const critical = useGet<S["AssetCriticality"][]>("criticality");
  const { name, tone, methods } = useLevels();
  const host = (id: string) => assets.data?.find((a) => a.asset_id === id)?.hostname ?? "";
  const tier = (id: string) => critical.data?.find((c) => c.asset_id === id);
  const about = (id: string) => (risks.data ?? []).filter((r) => r.asset_id === id);

  return (
    <Page title="Assets and risks" intro="The shared asset registry, and every risk recorded on those assets." actions={<button className="btn primary" onClick={() => setAdding(true)}><Plus size={17} aria-hidden /> Add a risk</button>}>
      <Tabs value={tab} onChange={(t) => setParams(t === "assets" ? { tab: t } : {})} tabs={[["risks", `Risks${risks.data ? ` (${risks.data.length})` : ""}`], ["assets", `Assets${assets.data ? ` (${assets.data.length})` : ""}`]]} />
      {tab === "risks" ? (
        <Panel>
          <Load query={risks}>{(rows) => (
            <Table caption="Risks" noun="risk" rows={rows} id={(r) => r.risk_id} empty="No risks yet" emptyText={<button className="btn" onClick={() => setAdding(true)}>Add the first risk</button>}
              search={(r) => `${r.title} ${r.description} ${r.risk_owner} ${host(r.asset_id)}`}
              filters={[
                { name: "Asset", options: (assets.data ?? []).map((a) => [a.asset_id, a.hostname]), test: (r, v) => r.asset_id === v },
                { name: "Method", options: [["none", "Not assessed"], ...methods.map((m): [string, string] => [m.id, m.name])], test: (r, v) => (r.method ?? "none") === v },
                { name: "Residual level", options: [["5", "Highest of its method"], ["4", "Upper part"], ["3", "Middle"], ["2", "Lower part"], ["1", "Lowest of its method"]], test: (r, v) => Math.round(tone(r.method, r.residual_level)) === Number(v) },
              ]}
              columns={[
                { head: "Risk", sort: (r) => r.title, cell: (r) => <><Link to={`/risks/${r.risk_id}`}>{r.title}</Link><small>{r.stride ? label(r.stride) : "No STRIDE category"}</small></> },
                { head: "Asset", sort: (r) => host(r.asset_id), cell: (r) => host(r.asset_id) },
                { head: "Inherent", sort: (r) => tone(r.method, r.inherent_level), cell: (r) => <Level method={r.method} value={r.inherent_level} /> },
                { head: "Residual", sort: (r) => tone(r.method, r.residual_level), cell: (r) => <Level method={r.method} value={r.residual_level} empty="Not calculated" /> },
                { head: "Method", sort: (r) => name(r.method), cell: (r) => name(r.method) },
                { head: "Owner", sort: (r) => r.risk_owner, cell: (r) => r.risk_owner },
                { head: "Added", sort: (r) => r.created_at, cell: (r) => day(r.created_at) },
              ]} />)}</Load>
        </Panel>
      ) : (
        <>
          <Panel title="Risks per asset"><Load query={assets}>{(rows) => {
            const items = rows.map((a) => ({ key: a.asset_id, name: a.hostname, value: about(a.asset_id).length })).filter((i) => i.value).sort((a, b) => b.value - a.value);
            return items.length ? <Bars caption="Risks per asset" items={items} /> : <Empty title="No risk is recorded on an asset yet" />;
          }}</Load></Panel>
          <Panel note="The registry belongs to the shared platform, so assets cannot be changed here. An asset's tier is raised when a more critical system needs it.">
            <Load query={assets}>{(rows) => (
              <Table caption="Assets" noun="asset" rows={rows} id={(a) => a.asset_id} search={(a) => `${a.hostname} ${a.ip_or_url} ${a.business_owner} ${a.applicable_standards.join(" ")}`}
                filters={[
                  { name: "Type", options: [...new Set(rows.map((a) => a.asset_type))].map((t) => [t, label(t)]), test: (a, v) => a.asset_type === v },
                  { name: "Zone", options: [...new Set(rows.map((a) => a.network_zone))].map((t) => [t, label(t)]), test: (a, v) => a.network_zone === v },
                  { name: "Tier", options: [1, 2, 3, 4].map((t) => [String(t), TIER[t]]), test: (a, v) => (tier(a.asset_id)?.effective_tier ?? a.criticality_tier) === Number(v) },
                ]}
                columns={[
                  { head: "Asset", sort: (a) => a.hostname, cell: (a) => <><button className="btn small" onClick={() => setAsset(a)}>{a.hostname}</button></> },
                  { head: "Type", sort: (a) => a.asset_type, cell: (a) => label(a.asset_type) },
                  { head: "Zone", sort: (a) => a.network_zone, cell: (a) => label(a.network_zone) },
                  { head: "Tier", sort: (a) => tier(a.asset_id)?.effective_tier ?? a.criticality_tier, cell: (a) => { const t = tier(a.asset_id); return t && t.effective_tier !== t.registry_tier ? <>{t.effective_tier} <small>Raised from {t.registry_tier}</small></> : a.criticality_tier; } },
                  { head: "Needs", number: true, sort: (a) => a.dependencies.length, cell: (a) => a.dependencies.length },
                  { head: "Risks", number: true, sort: (a) => about(a.asset_id).length, cell: (a) => about(a.asset_id).length },
                  { head: "Owner", sort: (a) => a.business_owner, cell: (a) => a.business_owner },
                ]} />)}</Load>
          </Panel>
        </>)}
      {adding && <NewRisk onClose={() => { setAdding(false); if (params.has("new")) setParams({}); }} />}
      {asset && <Dialog title={asset.hostname} wide onClose={() => setAsset(null)}><div className="stack-y">
        <Facts items={[["Type", label(asset.asset_type)], ["Address", <span className="mono">{asset.ip_or_url}</span>], ["Zone", label(asset.network_zone)], ["Tier in the registry", TIER[asset.criticality_tier]], ["Owner", asset.business_owner], ["Standards", asset.applicable_standards.join(", ") || "None"],
          ["MTD in the registry", minutes(asset.mtd_minutes)], ["RTO + WRT", minutes(asset.rto_minutes + asset.wrt_minutes)], ["Needs", asset.dependencies.map(host).join(", ") || "No other system"], ["Tier raised by", tier(asset.asset_id)?.raised_by.join(", ") || "Nothing"]]} />
        <h3>Risks on this asset</h3>
        {about(asset.asset_id).length ? <ul className="plain-list">{about(asset.asset_id).map((r) => <li key={r.risk_id}><Link to={`/risks/${r.risk_id}`}>{r.title}</Link> {r.residual_level ? <Level method={r.method} value={r.residual_level} /> : <State value="Not assessed" />}</li>)}</ul> : <p className="soft">None recorded.</p>}
      </div></Dialog>}
    </Page>);
}
