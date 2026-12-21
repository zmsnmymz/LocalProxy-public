function canonical6(words) {
  var i, n = 0, at = -1, best = 1, parts = [];
  for (i=0; i<8; i++) {
    parts.push(words[i].toString(16));
    n = words[i] === 0 ? n + 1 : 0;
    if (n > best) {
      at = i - n + 1;
      best = n;
    }
  }
  if (at < 0) return parts.join(":");
  return parts.slice(0,at).join(":") + "::" + parts.slice(at+best).join(":");
}
function under(h, d) {
  return h === d || (h.length > d.length && h.slice(-d.length-1) === "." + d);
}
function route(pair) {
  var value = pair.charAt(PHONE ? 1 : 0);
  return value === "D" ? DIRECT : value === "F" ? FALLBACK : ONLY;
}
function FindProxyForURL(url, host) {
  var h, a, i, j, m, bracket, kind = 0, local = false, rule;
  if (typeof host !== "string" || !host || host.length > 320 || /[^\x21-\x7e]/.test(host)) return ONLY;
  bracket = host.charAt(0) === "[";
  if (bracket || host.split(":").length === 2) {
    m = bracket ? /^\[([0-9a-fA-F:.]+)\](?::([0-9]{1,5}))?$/.exec(host) : /^([^:]+):([0-9]{1,5})$/.exec(host);
    if (!m || (m[2] && (+m[2] < 1 || +m[2] > 65535))) return ONLY;
    host = m[1];
  }
  if (host.indexOf(":") >= 0) {
    a = v6(host.toLowerCase());
    if (!a) return ONLY;
    kind = 6;
    local = (a[0]&65024) === 64512 || (a[0]&65472) === 65152;
    host = canonical6(a);
    if (!(a[0]|a[1]|a[2]|a[3]|a[4])) {
      if (a[5] === 0 && a[6] === 0 && a[7] === 1) local = true;
      if (a[5] === 65535) {
        a = [a[6]>>8, a[6]&255, a[7]>>8, a[7]&255];
        kind = 4;
        host = a.join(".");
        local = local4(a);
      }
    }
  } else {
    if (bracket) return ONLY;
    host = host.replace(/\.$/,"");
    if (!host || host.length > 253) return ONLY;
    h = host.toLowerCase();
    if (/^[0-9.]+$/.test(h)) {
      a = v4(h);
      if (!a) return ONLY;
      kind = 4;
      local = local4(a);
    } else {
      if (/^(0x[a-f0-9]+|\d+)(\.(0x[a-f0-9]+|\d+)){0,3}$/.test(h)) return ONLY;
      a = h.split(".");
      for (i=0; i<a.length; i++) if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(a[i])) return ONLY;
      for (i=0; i<PROTECTED.length; i++) if (under(h, PROTECTED[i])) return ONLY;
      local = a.length === 1 || under(h,"local") || under(h,"lan");
    }
  }
  host = host.toLowerCase();
  if (local) return DIRECT;
  if (kind) return FALLBACK;
  for (i=0; i<RULES.length; i++) {
    rule = RULES[i];
    for (j=0; j<rule[1].length; j++) {
      if (rule[0] ? host === rule[1][j] : under(host,rule[1][j])) return route(rule[2]);
    }
  }
  return under(host,"cn") ? route(CN) : FALLBACK;
}
