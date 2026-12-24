// Shared visit counter for all novvicki.pl sites (novvicki.pl, indie-campers.novvicki.pl,
// podcast-digest.novvicki.pl and its GitHub Pages copy, polowanie.novvicki.pl, splitit.appstash.pl
// (formerly splitit.novvicki.pl), merdamy.appstash.pl, appstash.pl, dachowy.fun).
// Include it on every page:
//   <script src="https://novvicki.pl/api/web.js" async></script>
// and read the total from https://novvicki.pl/api/count.php?host=<location.hostname>.
//
// Every page load sends one "view" beacon (the first one in a browser session also counts as a
// session). When the page is hidden or closed it sends an "end" beacon with the active time and
// the scroll depth reached. No cookies, no IP address, no identifier: a per-site visit count in
// localStorage is the only thing kept between sessions. With Do Not Track or Global Privacy
// Control on, only the anonymous counters are recorded (visit.php skips the detailed event).
(() => {
  const API = "https://novvicki.pl/api/visit.php";
  const store = (s, k, v) => {
    try {
      if (v === undefined) return s.getItem(k);
      s.setItem(k, v);
    } catch (e) {}
    return null;
  };
  let session, local;
  try { session = window.sessionStorage; local = window.localStorage; } catch (e) {}
  const send = (params) => {
    try {
      const q = new URLSearchParams(params);
      if (!(navigator.sendBeacon && navigator.sendBeacon(API + "?" + q))) {
        fetch(API + "?" + q, { method: "POST", keepalive: true, mode: "no-cors" }).catch(() => {});
      }
    } catch (e) {}
  };
  // wd: the browser is driven by automation (link scanners); such visits are not counted
  // hl: window larger than the screen at normal zoom, impossible outside headless browsers
  const hl = innerWidth > screen.width + 1 && innerHeight > screen.height + 1 && (window.devicePixelRatio || 1) >= 1;
  const base = { host: location.hostname, path: location.pathname.slice(0, 120),
    wd: navigator.webdriver ? 1 : 0, hl: hl ? 1 : 0 };

  // ---- view ----
  const isNew = !(session && store(session, "web-session"));
  if (session) store(session, "web-session", "1");

  let visits = 0, lastDays = "";
  if (local) {
    visits = parseInt(store(local, "web-visits") || "0", 10) || 0;
    const last = parseInt(store(local, "web-last") || "0", 10) || 0;
    if (isNew) {
      if (last) lastDays = String(Math.floor((Date.now() - last) / 86400000));
      visits += 1;
      store(local, "web-visits", String(visits));
      store(local, "web-last", String(Date.now()));
    }
  }

  let ref = "";
  try { ref = document.referrer ? new URL(document.referrer).hostname : ""; } catch (e) {}
  const url = new URLSearchParams(location.search);
  const nav = (performance.getEntriesByType && performance.getEntriesByType("navigation")[0]) || {};
  const conn = navigator.connection || {};
  const mq = (q) => { try { return matchMedia(q).matches; } catch (e) { return false; } };

  send({
    e: "view", ...base,
    new: isNew ? 1 : 0,
    ref,
    utm_source: (url.get("utm_source") || "").slice(0, 60),
    utm_medium: (url.get("utm_medium") || "").slice(0, 60),
    utm_campaign: (url.get("utm_campaign") || "").slice(0, 60),
    click: url.has("fbclid") ? "facebook" : url.has("gclid") ? "google" : url.has("msclkid") ? "bing" : "",
    lang: navigator.language || "",
    langs: (navigator.languages || []).slice(0, 4).join(","),
    tz: (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) { return ""; } })(),
    tzo: -new Date().getTimezoneOffset(),
    sw: screen.width, sh: screen.height,
    vw: window.innerWidth, vh: window.innerHeight,
    dpr: Math.round((window.devicePixelRatio || 1) * 100) / 100,
    theme: mq("(prefers-color-scheme: dark)") ? "dark" : "light",
    motion: mq("(prefers-reduced-motion: reduce)") ? "reduce" : "",
    contrast: mq("(prefers-contrast: more)") ? "more" : "",
    pwa: mq("(display-mode: standalone)") || navigator.standalone ? 1 : 0,
    touch: navigator.maxTouchPoints || 0,
    net: conn.effectiveType || "",
    save: conn.saveData ? 1 : 0,
    cores: navigator.hardwareConcurrency || "",
    mem: navigator.deviceMemory || "",
    visits, last: lastDays,
    nav: nav.type || "",
    ttfb: nav.responseStart ? Math.round(nav.responseStart) : "",
    dnt: navigator.globalPrivacyControl || navigator.doNotTrack === "1" || window.doNotTrack === "1" ? 1 : 0,
  });

  // ---- end: active time and scroll depth ----
  let visibleSince = document.visibilityState === "visible" ? performance.now() : 0;
  let active = 0;           // visible milliseconds not reported yet
  let maxScroll = 0;        // highest scroll depth seen, in percent
  let reported = 0;         // highest scroll bucket already reported
  const depth = () => {
    const doc = document.documentElement;
    const total = Math.max(doc.scrollHeight, document.body ? document.body.scrollHeight : 0);
    const seen = window.scrollY + window.innerHeight;
    return total > 0 ? Math.min(100, Math.round((seen / total) * 100)) : 100;
  };
  const onScroll = () => { const d = depth(); if (d > maxScroll) maxScroll = d; };
  addEventListener("scroll", onScroll, { passive: true });
  addEventListener("load", onScroll);
  onScroll();

  const flush = () => {
    if (visibleSince) { active += performance.now() - visibleSince; visibleSince = 0; }
    const sec = Math.min(1800, Math.round(active / 1000));
    const buckets = [25, 50, 75, 100].filter((b) => maxScroll >= b && b > reported);
    if (!sec && !buckets.length) return;
    if (buckets.length) reported = buckets[buckets.length - 1];
    active = 0;
    send({ e: "end", ...base, sec, scroll: buckets.join(","), max: maxScroll });
  };
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") flush();
    else visibleSince = performance.now();
  });
  addEventListener("pagehide", flush);
})();
