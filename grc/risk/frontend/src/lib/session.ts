import { createContext, useContext } from "react";

export const SessionContext = createContext("");
export const useRole = () => useContext(SessionContext);

/** The API names pages of the older /ui screens. These are the same pages here. */
export function pageOf(old: string, todo?: string): string {
  if (todo === "treatment_late") return "/treatments?late=1";
  const [, , name, id] = old.split("/");
  const pages: Record<string, string> = { continuity: "/recovery", findings: "/incidents?tab=findings", dashboard: "/" };
  if (name === "reviews" && id) return `/reviews/${id}`;
  if (name === "approvals" && id) return `/approvals?open=${id}`;
  return pages[name] ?? (id ? `/${name}/${id}` : `/${name}`);
}
