"use strict";

(() => {
  const dialog = document.getElementById("ip-dialog");
  const dialogAddress = document.getElementById("ip-dialog-address");
  const dialogMessage = document.getElementById("ip-dialog-message");
  const dialogSections = document.getElementById("ip-dialog-sections");
  const countryNames = new Intl.DisplayNames(["en-GB"], { type: "region" });
  const fullDate = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeZone: "UTC" });
  const monthDate = new Intl.DateTimeFormat("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });
  const addressSelector = ".ip-address[data-ip]";
  const batchSize = 64;
  const countryCache = new Map();
  const countryQueue = new Map();
  const countryLoading = new Set();
  const watched = new Set();
  let unavailableUntil = 0;
  let countryTimer;
  let detailRequest;

  function node(tag, className, value) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (value !== undefined) element.textContent = value;
    return element;
  }

  function normalizedCountry(value) {
    return typeof value === "string" && /^[a-z]{2}$/i.test(value) ? value.toUpperCase() : null;
  }

  function countryName(code) {
    const country = normalizedCountry(code);
    return country ? countryNames.of(country) || country : null;
  }

  function formatDate(value) {
    if (typeof value !== "string") return null;
    const date = Date.parse(value);
    if (!Number.isFinite(date)) return null;
    return (/^\d{4}-\d{2}$/.test(value) ? monthDate : fullDate).format(date);
  }

  function validAddress(address) {
    if (typeof address !== "string" || address.length > 64) return false;
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(address)) {
      return address.split(".").every((octet) => Number(octet) <= 255);
    }
    const [value] = address.split("%");
    if (!value.includes(":") || !/^[0-9a-f:.]+(?:%[0-9a-z_.-]+)?$/i.test(address)) return false;
    try { return new URL(`http://[${value}]/`).hostname.startsWith("["); } catch { return false; }
  }

  function formatEndpoint(address, port) {
    if (port == null) return address;
    return `${address.includes(":") ? `[${address}]` : address}:${port}`;
  }

  function updateFlag(flag, code) {
    const country = normalizedCountry(code);
    flag.hidden = !country;
    flag.className = country ? `famfamfam-flag-${country.toLowerCase()} ip-country-flag` : "ip-country-flag";
    flag.setAttribute("aria-hidden", "true");
  }

  function applyCountry(button, code) {
    updateFlag(button.firstElementChild, code);
    const name = countryName(code);
    const label = button.dataset.ipLabel;
    button.setAttribute("aria-label", name ? `${label} · ${name}` : label);
    button.title = name ? `Estimated country · ${name}` : label;
  }

  function rememberCountry(key, code) {
    if (!countryCache.has(key) && countryCache.size >= 4096) countryCache.delete(countryCache.keys().next().value);
    countryCache.set(key, normalizedCountry(code));
  }

  function refreshFlags() {
    for (const button of document.querySelectorAll(addressSelector)) {
      const key = button.dataset.ip.toLowerCase();
      if (countryCache.has(key)) applyCountry(button, countryCache.get(key));
    }
  }

  async function postJson(path, payload, signal) {
    const response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      cache: "no-store",
      signal,
    });
    if (!response.ok) throw new Error("IP lookup unavailable");
    return response.json();
  }

  function scheduleCountries() {
    if (countryTimer === undefined && countryQueue.size > 0) {
      countryTimer = setTimeout(flushCountries, 65);
    }
  }

  async function flushCountries() {
    countryTimer = undefined;
    if (Date.now() < unavailableUntil) {
      countryQueue.clear();
      return;
    }
    const active = new Set(Array.from(document.querySelectorAll(addressSelector), (button) => button.dataset.ip.toLowerCase()));
    for (const key of countryQueue.keys()) {
      if (!active.has(key)) countryQueue.delete(key);
    }
    const batch = [...countryQueue].slice(0, batchSize);
    if (batch.length === 0) return;
    for (const [key] of batch) {
      countryQueue.delete(key);
      countryLoading.add(key);
    }
    try {
      const result = await postJson("./api/ip/countries", { addresses: batch.map(([, address]) => address) });
      if (result.available) {
        for (const [key, address] of batch) {
          const code = Object.hasOwn(result.countries || {}, address) ? result.countries[address] : null;
          rememberCountry(key, code);
        }
        refreshFlags();
      } else {
        unavailableUntil = Date.now() + 60_000;
      }
    } catch {
      unavailableUntil = Date.now() + 30_000;
    } finally {
      for (const [key] of batch) countryLoading.delete(key);
      scheduleCountries();
    }
  }

  function queueCountry(button) {
    if (!button.isConnected) return;
    const address = button.dataset.ip;
    const key = address.toLowerCase();
    if (countryCache.has(key)) {
      applyCountry(button, countryCache.get(key));
    } else if (!countryLoading.has(key) && !countryQueue.has(key) && Date.now() >= unavailableUntil) {
      countryQueue.set(key, address);
      scheduleCountries();
    }
  }

  const observer = typeof IntersectionObserver === "function" ? new IntersectionObserver((entries) => {
    for (const { target, isIntersecting } of entries) {
      if (!isIntersecting) continue;
      observer.unobserve(target);
      watched.delete(target);
      queueCountry(target);
    }
  }) : null;

  if (observer) {
    new MutationObserver(() => {
      for (const button of watched) {
        if (button.isConnected) continue;
        observer.unobserve(button);
        watched.delete(button);
      }
    }).observe(document.body, { childList: true, subtree: true });
  }

  function watchCountry(button) {
    queueMicrotask(() => {
      if (!button.isConnected) return;
      if (!observer || countryCache.has(button.dataset.ip.toLowerCase())) {
        queueCountry(button);
      } else {
        watched.add(button);
        observer.observe(button);
      }
    });
  }

  function renderAddress(address, { port, demo = false, missing = "—" } = {}) {
    if (!validAddress(address)) return document.createTextNode(address || missing);
    const button = node("button", "ip-address");
    button.type = "button";
    button.dataset.ipLabel = `IP address details ${address}${port == null ? "" : `, port ${port}`}`;
    const flag = node("span");
    button.append(flag, node("span", "ip-address-text", formatEndpoint(address, port)));
    applyCountry(button, null);
    button.addEventListener("click", () => openAddress(address, demo));
    if (!demo) {
      button.dataset.ip = address;
      watchCountry(button);
    }
    return button;
  }

  function showMessage(message) {
    dialogMessage.textContent = message;
    dialogMessage.hidden = !message;
  }

  function section(title) {
    const group = node("section", "ip-dialog-section");
    group.append(node("h3", "", title));
    dialogSections.append(group);
    return group;
  }

  function fields(group, entries) {
    const list = node("dl", "event-details");
    for (const [label, value] of entries) {
      if (value == null || value === "") continue;
      const description = node("dd");
      if (value instanceof Node) description.append(value);
      else description.textContent = value;
      list.append(node("dt", "", label), description);
    }
    if (list.childElementCount > 0) group.append(list);
  }

  function geoCountry(code) {
    const value = node("span", "ip-country-value");
    const flag = node("span");
    updateFlag(flag, code);
    value.append(flag, node("span", "", countryName(code)));
    return value;
  }

  function safeLink(value) {
    if (typeof value !== "string") return null;
    try {
      const url = new URL(value);
      return url.protocol === "https:" && !url.username && !url.password ? url.href : null;
    } catch { return null; }
  }

  function renderPublic(info) {
    const country = normalizedCountry(info.countryCode);
    const location = section("Estimated location");
    fields(location, [
      ["Country", country ? geoCountry(country) : "Country unavailable for this address"],
      ["DB-IP data", formatDate(info.countryDataDate)],
    ]);

    const registration = section("Network registration");
    const rdap = info.rdap || { status: "unavailable" };
    if (rdap.status === "ok") {
      fields(registration, [
        ["Registered organisation", rdap.organization], ["Network name", rdap.name],
        ["Registry", rdap.registry], ["Handle", rdap.handle], ["Type", rdap.type],
        ["Range start", rdap.startAddress], ["Range end", rdap.endAddress],
        ["Network prefixes", Array.isArray(rdap.cidrs) ? rdap.cidrs.join(", ") : null],
        ["Registered country", countryName(rdap.countryCode)],
        ["Registration date", formatDate(rdap.registeredAt)], ["Last updated", formatDate(rdap.updatedAt)],
      ]);
      const url = safeLink(rdap.url);
      if (url) {
        const link = node("a", "", "View registry record");
        link.href = url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        registration.append(link);
      }
    } else {
      registration.append(node("p", "", rdap.status === "not_found" ? "No network registration found." : "Network registry data is temporarily unavailable."));
    }
    dialogSections.append(node("p", "ip-dialog-footnote", "This record describes a network block. An IP address alone cannot identify an individual."));
  }

  async function openAddress(address, demo) {
    detailRequest?.abort();
    dialogAddress.textContent = address;
    dialogSections.replaceChildren();
    showMessage(demo ? "Simulated address in demo mode." : "Looking up network data…");
    if (!dialog.open) dialog.showModal();
    if (demo) return;
    const request = new AbortController();
    detailRequest = request;
    try {
      const info = await postJson("./api/ip/details", { address }, request.signal);
      if (request.signal.aborted) return;
      showMessage("");
      if (info.scope === "public") {
        if (info.countryCode) {
          rememberCountry(address.toLowerCase(), info.countryCode);
          refreshFlags();
        }
        renderPublic(info);
      } else {
        const heading = info.scope === "private" ? "Private address" : "Special-purpose address";
        section(heading).append(node("p", "", "Geolocation and registry lookups are available for public addresses only."));
      }
    } catch {
      if (!request.signal.aborted) showMessage("Could not load details for this IP address.");
    }
  }

  document.getElementById("ip-dialog-close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => { if (!dialog.open) detailRequest?.abort(); });
  window.vigorIps = Object.freeze({ address: renderAddress });
})();
