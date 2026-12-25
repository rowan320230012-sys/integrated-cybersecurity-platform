import type { CSSProperties } from "react";
import { useGet, useList } from "./api";
import type { Asset, Method, Risk } from "./types";

export const useRisks = () => useList<Risk>("risks", true);
export const useAssets = () => useGet<Asset[]>("assets");
export const useMethods = () => useGet<Method[]>("methodologies");

export function useHost() {
  const { data } = useAssets();
  return (id: string) => data?.find((a) => a.asset_id === id)?.hostname ?? "Unknown asset";
}

/** The levels of one method, lowest first. They mean nothing in another method. */
export const levelsOf = (method: Method | undefined) => method?.risk_levels ?? method?.levels ?? [];

/** A place from 1 (lowest level of the method) to 5 (highest). 0: no level. Only for colour and order. */
export function toneOf(method: Method | undefined, level: string | null | undefined): number {
  const all = levelsOf(method);
  const at = level ? all.indexOf(level) : -1;
  if (at < 0) return 0;
  return all.length < 2 ? 3 : 1 + (at / (all.length - 1)) * 4;
}

/** Five colours, and mixes of two neighbours for methods with more levels, so no two levels look the same. */
export function toneStyle(tone: number): CSSProperties {
  const low = Math.floor(tone);
  const mix = Math.round((tone - low) * 100);
  return { background: mix ? `color-mix(in oklab, var(--t${low + 1}) ${mix}%, var(--t${low}))` : `var(--t${low})`, color: tone > 4.6 ? "#fff" : undefined };
}

export function useLevels() {
  const { data } = useMethods();
  const find = (id: string | null | undefined) => data?.find((m) => m.id === id);
  return {
    methods: data ?? [],
    find,
    name: (id: string | null | undefined) => (id ? (find(id)?.name ?? id) : "Not assessed"),
    tone: (id: string | null | undefined, level: string | null | undefined) => toneOf(find(id), level),
  };
}

export const STRIDE = ["spoofing", "tampering", "repudiation", "information_disclosure", "denial_of_service", "elevation_of_privilege"] as const;
export const REGIMES: Record<string, string> = { gdpr: "GDPR", egypt_pdpl: "Egypt PDPL" };
