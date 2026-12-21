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
