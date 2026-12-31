"use strict";
const el = (id) => document.getElementById(id);
const money = (cents) =>
  new Intl.NumberFormat("en-IN", { style: "currency", currency: "INR" }).format(
    cents / 100,
  );
let mode = "login",
  user = null,
  catalog = [],
  basket = [];
const say = (message) => {
  el("notice").textContent = message;
};
const show = (id, visible) => {
  el(id).hidden = !visible;
};
async function api(path, method = "GET", body = {}) {
  const options = { method, credentials: "same-origin", cache: "no-store" };
  if (method !== "GET") {
    options.headers = {
      "Content-Type": "application/json",
      "X-SecureCart-Request": "1",
    };
    options.body = JSON.stringify(body);
  }
  const res = await fetch("/api/" + path, options);
  if (res.status === 204) return null;
  const data = await res.json();
  if (!res.ok) {
    if (res.status === 401 && user) {
      resetGuest();
    }
    throw new Error(data.detail || "Request could not be completed.");
  }
  return data;
}
const textNode = (tag, text, cls) => {
  const node = document.createElement(tag);
  node.textContent = text;
  if (cls) node.className = cls;
  return node;
};
async function act(button, action) {
  button.disabled = true;
  say("");
  try {
    await action();
  } catch (error) {
    say(error.message);
  } finally {
    button.disabled = button === el("checkout") && !basket.length;
  }
}
function button(label, action) {
  const b = textNode("button", label, "quiet");
  b.type = "button";
  b.addEventListener("click", () => act(b, action));
  return b;
}
function row(target, title, detail, actions = []) {
  const r = document.createElement("div");
  r.className = "row";
  const left = document.createElement("div");
  left.append(textNode("strong", title), textNode("small", detail, "detail"));
  const right = document.createElement("div");
  right.className = "action";
  right.append(...actions);
  r.append(left, right);
  target.append(r);
}
function renderCatalog() {
  const target = el("catalog");
  target.replaceChildren();
  for (const p of catalog) {
    const actions = [textNode("span", money(p.price_cents))];
    if (user?.role === "customer")
      actions.push(
        button("Add", async () => {
          const q = basket.find((i) => i.product_id === p.id)?.quantity || 0;
          await api("cart/" + p.id, "PUT", { quantity: q + 1 });
          await refresh();
          say(p.name + " added to cart.");
        }),
      );
    row(target, p.name, p.detail, actions);
  }
}
function resetGuest() {
  user = null;
  basket = [];
  el("credentials").reset();
  el("verification").reset();
  el("setup-key").textContent = "";
  el("member-label").textContent = "";
  el("identity").textContent = "Guest";
  for (const id of ["cart", "orders", "order-detail"]) el(id).replaceChildren();
  for (const id of [
    "mfa",
    "enrollment",
    "member",
    "orders-panel",
    "cart-panel",
  ])
    show(id, false);
  show("guest", true);
  renderCatalog();
}
async function refresh() {
  renderCatalog();
  if (!user) return;
  show("guest", false);
  show("mfa", false);
  show("member", true);
  show("orders-panel", true);
  el("identity").textContent = user.handle;
  el("member-label").textContent = user.handle + " · " + user.role;
  show("cart-panel", user.role === "customer");
  el("orders-title").textContent =
    user.role === "staff" ? "Fulfilment queue" : "My orders";
  if (user.role === "customer") {
    basket = await api("cart");
    const c = el("cart");
    c.replaceChildren();
    if (!basket.length) c.append(textNode("p", "Your cart is empty.", "empty"));
    for (const i of basket)
      row(c, i.name, i.quantity + " × " + money(i.unit_cents), [
        button("Remove", async () => {
          await api("cart/" + i.product_id, "PUT", { quantity: 0 });
          await refresh();
        }),
      ]);
    if (basket.length)
      c.append(
        textNode(
          "p",
          "Total " +
            money(basket.reduce((n, i) => n + i.unit_cents * i.quantity, 0)),
        ),
      );
    el("checkout").disabled = !basket.length;
  }
  const orders = await api("orders"),
    target = el("orders");
  target.replaceChildren();
  if (!orders.length) target.append(textNode("p", "No orders yet.", "empty"));
  for (const o of orders) {
    const actions = [
      button("View", async () => {
        const d = await api("orders/" + o.id);
        el("order-detail").textContent =
          d.items.map((i) => i.name + " × " + i.quantity).join(" · ") +
          " — " +
          money(d.total_cents);
      }),
    ];
    if (user.role === "staff" && o.status === "placed")
      actions.push(
        button("Mark shipped", async () => {
          await api("orders/" + o.id + "/ship", "POST");
          await refresh();
          say("Order marked shipped.");
        }),
      );
    row(
      target,
      "Order " + o.id.slice(0, 8),
      o.status + " · " + money(o.total_cents),
      actions,
    );
  }
}
for (const name of ["login", "register"])
  el(name + "-tab").onclick = () => {
    mode = name;
    say("");
    el("password").autocomplete =
      name === "login" ? "current-password" : "new-password";
    show("password-help", name === "register");
    for (const tab of ["login", "register"])
      el(tab + "-tab").setAttribute("aria-pressed", String(tab === name));
  };
el("credentials").onsubmit = (e) => {
  e.preventDefault();
  act(el("submit-credentials"), async () => {
    const result = await api(mode, "POST", {
      handle: el("handle").value,
      password: el("password").value,
    });
    el("password").value = "";
    show("guest", false);
    show("mfa", true);
    show("enrollment", result.stage === "enroll");
    el("setup-key").textContent = result.setup_key || "";
    el("code").focus();
  });
};
el("verification").onsubmit = (e) => {
  e.preventDefault();
  act(e.submitter, async () => {
    user = await api("verify", "POST", { code: el("code").value });
    el("setup-key").textContent = "";
    el("code").value = "";
    await refresh();
    say("Signed in.");
  });
};
async function signOut() {
  await api("logout", "POST");
  resetGuest();
  say("Signed out.");
}
for (const id of ["cancel", "logout"])
  el(id).onclick = (e) => act(e.currentTarget, signOut);
el("checkout").onclick = (e) =>
  act(e.currentTarget, async () => {
    const order = await api("orders", "POST");
    await refresh();
    say("Order placed · " + money(order.total_cents));
  });
(async () => {
  try {
    catalog = await api("catalog");
    renderCatalog();
    const session = await fetch("/api/me", { cache: "no-store" });
    if (session.ok) {
      user = await session.json();
      await refresh();
    }
  } catch (error) {
    say(error.message);
  }
})();
