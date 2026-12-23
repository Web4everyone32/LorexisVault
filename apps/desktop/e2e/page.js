// Helpers evaluated in the page before every step. They act on what the user
// sees: visible controls, found by their accessible names.
const visible = (element) => element.getClientRects().length > 0;
const text = (element) => (element?.textContent ?? "").replace(/\s+/g, " ").trim();
const spoken = (element) => {
  const copy = element.cloneNode(true);
  for (const part of copy.querySelectorAll("[aria-hidden=true]")) part.remove();
  return text(copy);
};
const nameOf = (element) =>
  element.getAttribute("aria-label") || [...(element.labels ?? [])].map(spoken).join(" ") || spoken(element);
const poll = async (what, find) => {
  const end = Date.now() + 30_000;
  for (;;) {
    const found = find();
    if (found) return found;
    if (Date.now() > end) throw new Error(`not on the page: ${what}`);
    await new Promise((next) => setTimeout(next, 50));
  }
};
const control = (
  name,
  selector = "button, input[type=radio], [role=menuitem], [role=option], [role=radio]",
) =>
  poll(name, () => {
    const all = [...document.querySelectorAll(selector)].filter(
      (element) => visible(element) && !element.disabled && element.getAttribute("aria-disabled") !== "true",
    );
    return all.find((item) => nameOf(item) === name) ?? all.find((item) => nameOf(item).startsWith(name));
  });
const press = async (name) => (await control(name)).click();
const openMenu = async (name) =>
  (await control(name)).dispatchEvent(
    new PointerEvent("pointerdown", { bubbles: true, cancelable: true, button: 0, pointerType: "mouse" }),
  );
const fill = async (name, value) => {
  const field = await poll(name, () =>
    [...document.querySelectorAll("input, textarea")].find((item) => visible(item) && nameOf(item) === name),
  );
  field.focus();
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), "value").set.call(field, value);
  field.dispatchEvent(new Event("input", { bubbles: true }));
};
const see = (words) => poll(words, () => text(document.body).includes(words));
const holds = (value) =>
  document.documentElement.outerHTML.includes(value) ||
  document.body.textContent.includes(value) ||
  [...document.querySelectorAll("input, textarea")].some((field) => field.value.includes(value));
