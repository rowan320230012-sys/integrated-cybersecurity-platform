import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { api, apiAll, ApiError } from "./lib/api";
import { levelsOf, toneOf } from "./lib/data";
import { countdown, label, minutes } from "./lib/format";
import { pageOf } from "./lib/session";
import type { Method } from "./lib/types";
import { Load } from "./ui/basic";
import { Boundary } from "./ui/Boundary";
import { Table } from "./ui/Table";

afterEach(() => vi.unstubAllGlobals());
const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });

test("the API error carries the message and the field", async () => {
  vi.stubGlobal("fetch", async () => reply(422, { error: { code: "VALIDATION_ERROR", message: "Not valid", details: [{ field: "body.inputs.impact", problem: "Choose a level" }] } }));
  const error = await api<never>("risks").catch((e: ApiError) => e);
  expect(error).toBeInstanceOf(ApiError);
  expect([error.message, error.fields]).toEqual(["Not valid", { impact: "Choose a level" }]);
});

test("a service that is away gives a clear message", async () => {
  vi.stubGlobal("fetch", async () => { throw new TypeError("network"); });
  expect((await api<never>("risks").catch((e: ApiError) => e)).message).toMatch(/did not answer/);
});

test("every page of a long list is read, and every request carries our header", async () => {
  const fetch = vi.fn(async (_url: string, _init: RequestInit) => reply(200, fetch.mock.calls.length === 1 ? Array(200).fill(1) : [2]));
  vi.stubGlobal("fetch", fetch);
  expect(await apiAll("risks")).toHaveLength(201);
  expect(fetch.mock.calls[1][0]).toBe("/api/v1/risks?limit=200&offset=200");
  expect((fetch.mock.calls[0][1].headers as Record<string, string>)["X-GRC-UI"]).toBe("1");
});

test("colour follows the place of a level inside its own method", () => {
  const three = { risk_levels: ["low", "medium", "high"] } as Method;
  expect(levelsOf(three).map((l) => toneOf(three, l))).toEqual([1, 3, 5]);
  expect(toneOf(three, "unknown")).toBe(0);
  expect(toneOf(undefined, "high")).toBe(0);
});

test("times, labels and old addresses", () => {
  expect([minutes(0), minutes(1500), minutes(-90)]).toEqual(["0 min", "1 d 1 h", "-1 h 30 min"]);
  expect(countdown(90061)).toBe("1d 01:01:01");
  expect(label("PENDING_CISO_APPROVAL")).toBe("Pending CISO approval");
  expect([pageOf("/ui/continuity"), pageOf("/ui/reviews/7"), pageOf("/ui/risks/3"), pageOf("/ui/treatments", "treatment_late")]).toEqual(["/recovery", "/reviews/7", "/risks/3", "/treatments?late=1"]);
});

const rows = [{ id: 1, name: "Beta", kind: "x" }, { id: 2, name: "Alpha", kind: "y" }];
const table = (data = rows) => <Table caption="Things" rows={data} id={(r) => r.id} search={(r) => r.name} filters={[{ name: "Kind", options: [["x", "X"], ["y", "Y"]], test: (r, v) => r.kind === v }]} columns={[{ head: "Name", sort: (r) => r.name, cell: (r) => r.name }]} />;
const names = () => screen.getAllByRole("cell").map((c) => c.textContent);

test("a table searches, filters, sorts and shows its empty states", () => {
  const { rerender } = render(table());
  fireEvent.click(screen.getByRole("button", { name: "Name" }));
  expect(names()).toEqual(["Alpha", "Beta"]);
  fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "x" } });
  expect(names()).toEqual(["Beta"]);
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "alpha" } });
  expect(screen.getByText("No match")).toBeTruthy();
  fireEvent.click(screen.getByText("Clear search and filters"));
  expect(names()).toHaveLength(2);
  rerender(table([]));
  expect(screen.getByText("Nothing here yet")).toBeTruthy();
});

test("loading, error and empty are three different states", () => {
  const query = { data: undefined as string[] | undefined, error: null as ApiError | null, isPending: true, refetch: vi.fn() };
  const show = (part: Partial<typeof query>) => <Load query={{ ...query, ...part }} empty="Nothing">{(d) => d.join()}</Load>;
  const { rerender } = render(show({}));
  expect(screen.getByLabelText("Loading")).toBeTruthy();
  rerender(show({ error: new ApiError(500, "Broken") }));
  fireEvent.click(screen.getByText("Try again"));
  expect(query.refetch).toHaveBeenCalled();
  rerender(show({ data: [] }));
  expect(screen.getByText("Nothing")).toBeTruthy();
  rerender(show({ data: ["a"], error: new ApiError(500, "Broken") }));
  expect(screen.getByText(/out of date/)).toBeTruthy();
});

test("a page that cannot be opened shows a message and not an empty window", () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const Broken = () => { throw new Error("Failed to fetch dynamically imported module"); };
  render(<Boundary><Broken /></Boundary>);
  expect(screen.getByRole("alert").textContent).toMatch(/could not be opened/);
  expect(screen.getByText("Reload page")).toBeTruthy();
});
