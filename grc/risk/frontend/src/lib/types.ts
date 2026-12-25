// Every shape comes from docs/openapi.json (npm run types), so the screens and the API agree.
import type { components } from "../schema";

export type S = components["schemas"];
export type Risk = S["RiskRead"];
export type Asset = Required<Omit<S["Asset"], "asset_id">> & { asset_id: string };
export type Assessment = S["AssessmentRead"];
export type Finding = S["FindingRead"];
export type Incident = S["IncidentRead"];
export type Treatment = S["TreatmentRead"];
export type Approval = S["ApprovalRead"];
export type Safeguard = S["SafeguardRead"];
export type Optimization = S["OptimizationRead"];
export type Bia = S["BiaCurrent"];
export type Plan = S["PlanRead"];
export type Vendor = S["VendorRead"];
export type Breach = S["BreachRead"];
export type Review = S["ReviewRead"];

/** /methodologies has no schema in the API, so its shape is written here. */
export interface Method {
  id: string;
  name: string;
  version: string;
  source_status: string;
  source: { document: string };
  note: string;
  limits?: string;
  levels?: string[];
  risk_levels?: string[];
  meaning?: Record<string, string>;
  options?: Record<string, Record<string, string>>;
  safeguard_fields: string[];
}
