const SHORT = /\b(ad|api|ciso|csirt|db|dmz|hr|ip|lan|llm|sla|sql)\b/gi;

export const label = (text: string | number | null | undefined) => {
  const words = String(text ?? "").replaceAll("_", " ");
  const plain = words === words.toUpperCase() && words.length > 3 ? words.toLowerCase() : words;
  return (plain.charAt(0).toUpperCase() + plain.slice(1)).replace(SHORT, (word) => word.toUpperCase());
};

/** All times in this system are UTC, and are shown as UTC. */
export const when = (iso: string | null | undefined) =>
  iso ? `${new Date(iso).toISOString().slice(0, 16).replace("T", " ")} UTC` : "Not recorded";
export const day = (iso: string | null | undefined) => (iso ? iso.slice(0, 10) : "None");
export const today = () => new Date().toISOString().slice(0, 10);

export const money = (value: number) => value.toLocaleString("en-US");
export const count = (n: number, one: string, many = `${one}s`) => `${money(n)} ${n === 1 ? one : many}`;

export function minutes(total: number) {
  const sign = total < 0 ? "-" : "";
  const left = Math.abs(total);
  const parts = [
    [Math.floor(left / 1440), "d"],
    [Math.floor((left % 1440) / 60), "h"],
    [left % 60, "min"],
  ].filter(([n]) => n);
  return sign + (parts.length ? parts.map(([n, unit]) => `${n} ${unit}`).join(" ") : "0 min");
}

export function seconds(total: number | null | undefined) {
  if (total == null) return "No data";
  return total < 60 ? `${Math.round(total)} s` : `${minutes(Math.floor(total / 60))}${Math.round(total % 60) ? ` ${Math.round(total % 60)} s` : ""}`;
}

export function countdown(total: number) {
  const left = Math.abs(Math.trunc(total));
  const two = (n: number) => String(n).padStart(2, "0");
  const days = Math.floor(left / 86400);
  return `${days ? `${days}d ` : ""}${two(Math.floor((left % 86400) / 3600))}:${two(Math.floor((left % 3600) / 60))}:${two(left % 60)}`;
}
