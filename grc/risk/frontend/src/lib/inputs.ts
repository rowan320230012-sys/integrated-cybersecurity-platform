import { useGet } from "./api";
import { label } from "./format";
import type { Method } from "./types";

export interface Input { name: string; text: string; values: (string | number)[] | null; long: boolean }
type Node = { $ref?: string; enum?: (string | number)[]; const?: string; properties?: Record<string, Node>; description?: string; maxLength?: number };

const NIST: Record<string, string> = {
  likelihood_of_initiation_or_occurrence: "Likelihood that the threat event is initiated or occurs",
  likelihood_of_adverse_impact: "Likelihood that it then causes adverse impact",
  impact: "Level of impact",
};

/** What each method asks for, read from the API's own description, so that a list is never kept twice. */
export function useInputs() {
  const { data } = useGet<{ components: { schemas: Record<string, Node> } }>("/openapi.json");
  const schemas = data?.components.schemas ?? {};
  const open = (node: Node | undefined): Node => (node?.$ref ? { ...schemas[node.$ref.split("/").pop()!], ...(node.description ? { description: node.description } : {}) } : (node ?? {}));
  return (method: string | undefined): Input[] => {
    const one = Object.values(schemas).find((s) => s.properties?.method?.const === method && s.properties?.inputs);
    return Object.entries(open(one?.properties?.inputs).properties ?? {}).map(([name, raw]) => {
      const node = open(raw);
      return { name, text: NIST[name] ?? node.description ?? label(name), values: node.enum ?? null, long: (node.maxLength ?? 0) > 200 };
    });
  };
}

/** The text of one choice, with its meaning where the method's own tables give one. */
export function choice(method: Method | undefined, field: string, value: string | number): string {
  return method?.options?.[field]?.[String(value)] ?? label(value);
}
