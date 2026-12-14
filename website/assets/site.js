// Copy buttons, the cookie consent banner and the analytics that load only after consent.
(() => {
  for (const button of document.querySelectorAll("[data-copy]")) {
    button.addEventListener("click", async () => {
      const target = document.querySelector(button.dataset.copy);
      if (!target) return;
      const label = button.querySelector("span");
      try {
        await navigator.clipboard.writeText(target.innerText.trim());
        if (label) label.textContent = "Copied";
      } catch {
        if (label) label.textContent = "Select and copy";
      }
      setTimeout(() => {
        if (label) label.textContent = "Copy";
      }, 2000);
    });
  }

  const banner = document.querySelector("[data-consent]");
  const configElement = document.getElementById("oc-analytics");
  if (!banner || !configElement) return;
  const config = JSON.parse(configElement.textContent);

  const KEY = "oc-consent";
  const MAX_AGE = 1000 * 60 * 60 * 24 * 180; // ask again after six months

  function stored() {
    try {
      const value = JSON.parse(localStorage.getItem(KEY) || "null");
      if (value && Date.now() - value.at < MAX_AGE) return value.choice;
    } catch {}
    return null;
  }

  function remember(choice) {
    try {
      localStorage.setItem(KEY, JSON.stringify({ choice, at: Date.now() }));
    } catch {}
  }

  function loadGoogleAnalytics(id) {
    window.dataLayer = window.dataLayer || [];
    window.gtag = function gtag() {
      window.dataLayer.push(arguments);
    };
    window.gtag("consent", "default", {
      ad_storage: "denied",
      ad_user_data: "denied",
      ad_personalization: "denied",
      analytics_storage: "granted",
    });
    window.gtag("js", new Date());
    window.gtag("config", id);
    const script = document.createElement("script");
    script.async = true;
    script.src = `https://www.googletagmanager.com/gtag/js?id=${encodeURIComponent(id)}`;
    document.head.appendChild(script);
  }

  function loadPostHog(key, host) {
    // PostHog's documented loader: a queueing stub, then array.js from PostHog's asset host.
    /* eslint-disable */
    !function(t,e){var o,n,p,r;e.__SV||(window.posthog=e,e._i=[],e.init=function(i,s,a){function g(t,e){var o=e.split(".");2==o.length&&(t=t[o[0]],e=o[1]),t[e]=function(){t.push([e].concat(Array.prototype.slice.call(arguments,0)))}}(p=t.createElement("script")).type="text/javascript",p.crossOrigin="anonymous",p.async=!0,p.src=s.api_host.replace(".i.posthog.com","-assets.i.posthog.com")+"/static/array.js",(r=t.getElementsByTagName("script")[0]).parentNode.insertBefore(p,r);var u=e;for(void 0!==a?u=e[a]=[]:a="posthog",u.people=u.people||[],u.toString=function(t){var e="posthog";return"posthog"!==a&&(e+="."+a),t||(e+=" (stub)"),e},u.people.toString=function(){return u.toString(1)+".people (stub)"},o="capture identify alias people.set people.set_once set_config register register_once unregister opt_out_capturing has_opted_out_capturing opt_in_capturing reset isFeatureEnabled onFeatureFlags getFeatureFlag getFeatureFlagPayload reloadFeatureFlags group".split(" "),n=0;n<o.length;n++)g(u,o[n]);e._i.push([i,s,a])},e.__SV=1)}(document,window.posthog||[]);
    /* eslint-enable */
    window.posthog.init(key, {
      api_host: host,
      person_profiles: "identified_only",
      persistence: "localStorage+cookie",
      autocapture: false,
      capture_pageview: true,
      disable_session_recording: true,
    });
  }

  let loaded = false;
  function start() {
    if (loaded) return;
    loaded = true;
    if (config.googleAnalyticsId) loadGoogleAnalytics(config.googleAnalyticsId);
    if (config.posthogKey) loadPostHog(config.posthogKey, config.posthogHost);
  }

  function clearAnalyticsCookies() {
    for (const cookie of document.cookie.split(";")) {
      const name = cookie.split("=")[0].trim();
      if (/^(_ga|_gid|_gat|ph_)/.test(name)) {
        const domain = location.hostname.replace(/^www\./, "");
        for (const d of ["", `; domain=${domain}`, `; domain=.${domain}`]) {
          document.cookie = `${name}=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/${d}`;
        }
      }
    }
    try {
      for (const key of Object.keys(localStorage)) if (key.startsWith("ph_")) localStorage.removeItem(key);
    } catch {}
  }

  function show() {
    banner.hidden = false;
  }

  for (const button of banner.querySelectorAll("[data-consent-choice]")) {
    button.addEventListener("click", () => {
      const choice = button.dataset.consentChoice;
      const before = stored();
      remember(choice);
      banner.hidden = true;
      if (choice === "granted") start();
      else {
        clearAnalyticsCookies();
        // A script that already ran keeps running until the page reloads.
        if (before === "granted" && loaded) location.reload();
      }
    });
  }
  for (const link of document.querySelectorAll("[data-consent-open]")) link.addEventListener("click", show);

  const choice = stored();
  if (choice === "granted") start();
  else if (choice === null) show();
})();
