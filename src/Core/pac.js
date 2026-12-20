function v4(s) {
  var a=s.split("."), i;
  if (a.length!==4) return null;
  for (i=0;i<4;i++) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(a[i]) || +a[i]>255) return null;
    a[i]=+a[i];
  }
  return a;
}
function local4(a) {
  return a[0]===10 || a[0]===127 || (a[0]===192 && a[1]===168) ||
         (a[0]===172 && a[1]>=16 && a[1]<=31) || (a[0]===169 && a[1]===254);
}
function v6(s) {
  var p=s.lastIndexOf(":"), a, i;
  if (s.indexOf(".")>=0) {
    a=v4(s.slice(p+1));
    if (!a) return null;
    s=s.slice(0,p+1)+(256*a[0]+a[1]).toString(16)+":"+(256*a[2]+a[3]).toString(16);
  }
  var t=s.split("::"), l=t[0]?t[0].split(":"):[], r=t[1]?t[1].split(":"):[];
  if (t.length>2 || (t.length===1 && l.length!==8) || (t.length===2 && l.length+r.length>=8)) return null;
  while (l.length+r.length<8) l.push("0");
  a=l.concat(r);
  for(i=0;i<8;i++) {
    if (!/^[0-9a-f]{1,4}$/.test(a[i])) return null;
    a[i]=parseInt(a[i],16);
  }
  return a;
}
function FindProxyForURL(url, host) {
  var h, a, i, j, rule, d, m, port, bracket;
  if (!host || host.length>320 || /[^\x21-\x7e]/.test(host)) return BLOCK;
  h=host.toLowerCase();
  bracket=h.charAt(0)==="[";
  if (bracket || h.split(":").length===2) {
    m=bracket ? /^\[([0-9a-f:.]+)\](?::([0-9]{1,5}))?$/.exec(h) : /^([^:]+):([0-9]{1,5})$/.exec(h);
    if (!m || (m[2] && (+m[2]<1 || +m[2]>65535))) return BLOCK;
    h=m[1];
  }
  if (h.indexOf(":")>=0) {
    a=v6(h);
    if (!a) return BLOCK;
    if ((a[0]&65024)===64512 || (a[0]&65472)===65152) return "DIRECT";
    if (!(a[0]|a[1]|a[2]|a[3]|a[4])) {
      if (a[5]===0 && a[6]===0 && a[7]===1) return "DIRECT";
      if (a[5]===65535 && local4([a[6]>>8,a[6]&255])) return "DIRECT";
    }
    return FALLBACK;
  }
  if (bracket) return BLOCK;
  h=h.replace(/\.$/,"");
  if (!h || h.length>253) return BLOCK;
  if (/^[0-9.]+$/.test(h)) {
    a=v4(h);
    return !a ? BLOCK : local4(a) ? "DIRECT" : FALLBACK;
  }
  if (/^(0x[a-f0-9]+|\d+)(\.(0x[a-f0-9]+|\d+)){0,3}$/.test(h)) return BLOCK;
  a=h.split(".");
  for(i=0;i<a.length;i++) if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(a[i])) return BLOCK;
  if (h==="localhost" || h==="local" || h==="lan" || dnsDomainIs(h,".local") || dnsDomainIs(h,".lan")) return "DIRECT";
  if (typeof STRICT_NAME!=="undefined" && a.length===1) return BLOCK;
  for(i=0;i<RULES.length;i++) {
    rule=RULES[i];
    for(j=0;j<rule[1].length;j++) {
      d=rule[1][j];
      if (h===d || (!rule[0] && dnsDomainIs(h,"."+d))) {
        if (rule[2]==="B") return BLOCK;
        return rule[2]==="P" ? ONLY : rule[2]==="D" ? "DIRECT" : FALLBACK;
      }
    }
  }
  return FALLBACK;
}
