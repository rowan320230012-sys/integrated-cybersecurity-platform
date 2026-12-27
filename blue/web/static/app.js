import { api, failed, h, icon, loading, note, toast } from "/static/ui.js";
import { pages } from "/static/pages.js";

const root = document.getElementById("app");
let main, side, turn = 0;

function login(message = "") {
  turn++;
  document.querySelector("dialog")?.remove();
  const error = h("div", {}, message && note(message, "bad"));
  const name = h("input", { required: true, minlength: 2, maxlength: 60, autocomplete: "name" });
  const key = h("input", { type: "password", required: true, autocomplete: "current-password" });
  root.replaceChildren(h("div", { class: "login" }, h("form", { class: "panel", onsubmit: async (event) => {
    event.preventDefault();
    event.submitter.disabled = true;
    try { shell(await api("session", "POST", { name: name.value, key: key.value })); } catch (problem) {
      error.replaceChildren(note(problem.message, "bad"));
      event.submitter.disabled = false;
      key.select();
    }
  } }, h("img", { src: "/static/icon.svg", alt: "" }), h("h1", {}, "Blue Team"),
  h("p", {}, "Detection and response. Sign in with your access key."),
  h("label", { class: "field" }, h("span", {}, "Your name"), name, h("small", {}, "Recorded with every decision you make.")),
  h("label", { class: "field" }, h("span", {}, "Access key"), key), error,
  h("button", { class: "btn primary" }, "Sign in"))));
  name.focus();
}

function shell(user) {
  main = h("main", { id: "main", tabindex: -1 });
  const close = () => side.classList.remove("open");
  side = h("aside", { class: "side" },
    h("div", { class: "brand" }, h("img", { src: "/static/icon.svg", alt: "" }), h("div", {}, h("b", {}, "Blue Team"), h("small", {}, "Detection and response"))),
    h("nav", { "aria-label": "Main" }, Object.entries(pages).map(([key, page]) => h("a", { href: `#/${key}`, "data-page": key, onclick: close }, icon(key), page.name))),
    h("div", { class: "who" }, h("div", {}, user.name, h("small", {}, user.role === "admin" ? "Administrator" : "SOC analyst")),
      h("button", { class: "round", type: "button", "aria-label": "Sign out", onclick: async () => {
        try { await api("session", "DELETE"); login(); } catch (problem) { toast(problem.message, "bad"); }
      } }, icon("out"))));
  root.replaceChildren(h("div", { class: "shell" },
    h("div", { class: "top" }, h("button", { class: "round", type: "button", "aria-label": "Menu", onclick: () => side.classList.toggle("open") }, icon("menu")),
      h("img", { src: "/static/icon.svg", alt: "" }), h("b", {}, "Blue Team")), side, main));
  main.addEventListener("click", close);
  render();
}

export async function render() {
  if (!main?.isConnected) return;
  const mine = ++turn;
  const [path, query] = location.hash.slice(2).split("?");
  const [key, id] = path.split("/");
  const page = pages[key] || pages.overview;
  document.title = `${page.name} · Blue Team`;
  for (const link of side.querySelectorAll("a")) {
    if (pages[link.dataset.page] === page) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  }
  main.replaceChildren(loading());
  try {
    const content = await page.show(id, Object.fromEntries(new URLSearchParams(query)));
    if (mine === turn) { main.replaceChildren(...[content].flat().filter(Boolean)); scrollTo(0, 0); }
  } catch (problem) { if (mine === turn) main.replaceChildren(failed(problem, render)); }
}

window.addEventListener("hashchange", () => { document.querySelector("dialog")?.close(); render(); });
window.addEventListener("refresh", render);
window.addEventListener("signed-out", () => main?.isConnected && login("Your session has ended. Sign in again."));
api("session").then(shell, (problem) => login(problem.status === 401 ? "" : problem.message));
