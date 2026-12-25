import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { ApiError } from "./lib/api";
import { today } from "./lib/format";
import { Form, problemOf, toBody, type Field } from "./ui/Form";

const cost: Field = { name: "cost", type: "number", min: 0, max: 100 };

test("a number field accepts only whole numbers in its range", () => {
  const problem = (cost_: string) => problemOf(cost, { cost: cost_ });
  expect([problem(""), problem("abc"), problem("1.5"), problem("-1"), problem("101")]).toEqual(["This is needed", "Enter a number", "Enter a whole number", "Must be 0 or more", "Must be 100 or less"]);
  expect(problem("0")).toBeUndefined();
});

test("dates respect the past and the future", () => {
  expect(problemOf({ name: "d", type: "date", limit: "not_past" }, { d: "2020-01-01" })).toMatch(/past/);
  expect(problemOf({ name: "d", type: "date", limit: "not_past" }, { d: today() })).toBeUndefined();
  expect(problemOf({ name: "d", type: "datetime", limit: "not_future" }, { d: "2099-01-01T00:00" })).toMatch(/future/);
});

test("the body has the types that the API asks for", () => {
  const fields: Field[] = [cost, { name: "at", type: "datetime" }, { name: "note", optional: true }, { name: "tick", type: "yes" }, { name: "hidden", show: () => false }];
  expect(toBody(fields, { cost: " 5 ", at: "2026-12-01T10:00", note: " ", hidden: "x" })).toEqual({ cost: 5, at: "2026-12-01T10:00:00.000Z", note: null, tick: false });
});

test("an incomplete form is not sent and says what is missing", () => {
  const send = vi.fn();
  render(<Form fields={[{ name: "title" }]} submit="Save" onSubmit={send} />);
  fireEvent.click(screen.getByText("Save"));
  expect(send).not.toHaveBeenCalled();
  expect(screen.getByText("This is needed")).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByLabelText("Title"));
  fireEvent.change(screen.getByLabelText("Title"), { target: { value: "A risk" } });
  fireEvent.click(screen.getByText("Save"));
  expect(send.mock.calls[0][0]).toEqual({ title: "A risk" });
});

test("problems from the service appear at their field, and others above the form", () => {
  render(<Form fields={[{ name: "title" }]} submit="Save" onSubmit={() => {}} error={new ApiError(422, "Not valid", "X", { title: "Too long", other: "Wrong" })} />);
  expect(screen.getByText("Not valid")).toBeTruthy();
  expect(screen.getByText("Too long")).toBeTruthy();
  expect(screen.getByText("Other: Wrong")).toBeTruthy();
});
