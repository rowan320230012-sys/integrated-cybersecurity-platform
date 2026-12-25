import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useToast } from "../ui/Toast";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly code = "ERROR",
    /** Problems per form field, by the last part of the field's path. */
    readonly fields: Record<string, string> = {},
  ) {
    super(message);
  }
}

export async function api<T>(path: string, options: { method?: string; body?: unknown } = {}): Promise<T> {
  const { method = "GET", body } = options;
  const form = body instanceof FormData;
  let reply: Response;
  try {
    reply = await fetch(path.startsWith("/") ? path : `/api/v1/${path}`, {
      method,
      credentials: "same-origin",
      headers: { "X-GRC-UI": "1", ...(body !== undefined && !form ? { "Content-Type": "application/json" } : {}) },
      body: body === undefined ? undefined : form ? body : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "The GRC service did not answer. Check that it is running, then try again.", "OFFLINE");
  }
  if (reply.status === 204) return undefined as T;
  const data = await reply.json().catch(() => null);
  if (!reply.ok) {
    if (reply.status === 401 && path !== "session") window.dispatchEvent(new Event("grc:signed-out"));
    const problem = data?.error;
    const fields: Record<string, string> = {};
    for (const one of problem?.details ?? []) {
      if (one?.field) fields[String(one.field).split(".").pop()!] = one.problem;
    }
    throw new ApiError(reply.status, problem?.message ?? `The service answered ${reply.status}.`, problem?.code, fields);
  }
  return data as T;
}

const PAGE = 200; // the largest page the API gives

/** Every row of a paged list, not only the first page. */
export async function apiAll<T>(path: string): Promise<T[]> {
  const rows: T[] = [];
  for (;;) {
    const page = await api<T[]>(`${path}${path.includes("?") ? "&" : "?"}limit=${PAGE}&offset=${rows.length}`);
    rows.push(...page);
    if (page.length < PAGE) return rows;
  }
}

/** live: ask again every 15 seconds, for data that arrives from other systems. */
export function useGet<T>(path: string | null, live = false) {
  return useQuery<T, ApiError>({
    queryKey: [path],
    queryFn: () => api<T>(path!),
    enabled: path !== null,
    refetchInterval: live ? 15_000 : false,
  });
}

export function useList<T>(path: string | null, live = false) {
  return useQuery<T[], ApiError>({
    queryKey: [path, "all"],
    queryFn: () => apiAll<T>(path!),
    enabled: path !== null,
    refetchInterval: live ? 15_000 : false,
  });
}

/** Sends a change, then reads everything on the screen again: one change can move many numbers. */
export function useSend<T = unknown>(done?: string) {
  const client = useQueryClient();
  const toast = useToast();
  return useMutation<T, ApiError, { path: string; body?: unknown; method?: string }>({
    mutationFn: ({ path, body, method = "POST" }) => api<T>(path, { method, body }),
    onSuccess: async () => {
      await client.invalidateQueries();
      if (done) toast(done);
    },
  });
}
