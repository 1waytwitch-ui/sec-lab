"use strict";
(() => {
  const local = window.SEC_RESULTS || {};
  const shot = local.screenshot;
  const byId = id => document.getElementById(id);
  if (typeof shot === "string" && /^[a-z0-9_-]+\.(png|webp|jpg)$/i.test(shot)) {
    const img = byId("capture");
    img.addEventListener("load", () => { byId("preview").hidden = false; });
    img.src = shot;
    byId("plein").href = shot;
  }
  if (Array.isArray(local.tests)) {
    for (const result of local.tests) {
      if (typeof result !== "string") continue;
      const item = document.createElement("li");
      item.textContent = result;
      byId("tests").appendChild(item);
    }
  }
  document.querySelectorAll(".artifact").forEach((row, i) => {
    const hash = (local.hashes || [])[i];
    if (typeof hash !== "string" || !/^[a-f0-9]{64}$/i.test(hash)) return;
    const field = document.createElement("code");
    field.textContent = hash.toUpperCase();
    field.className = "hash";
    field.title = "Empreinte SHA-256";
    row.firstElementChild.appendChild(field);
  });
})();
