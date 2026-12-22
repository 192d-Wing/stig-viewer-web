"""End-to-end OIDC login through Caddy -> app -> Keycloak for scripts/svw-local.sh,
using the generated test user from <state>/credentials.txt. Prints each hop;
never prints the password.  Usage: python3 -I svw-local-login.py <state-dir>"""
import http.cookiejar, json, re, ssl, sys, urllib.parse, urllib.request, html
from pathlib import Path

state = Path(sys.argv[1])
creds = dict(l.split(":", 1) for l in (state / "credentials.txt").read_text().splitlines())
creds = {k.strip(): v.strip() for k, v in creds.items()}
app = creds["App"]
ctx = ssl.create_default_context(cafile=str(state / "caddy-root.crt"))
jar = http.cookiejar.CookieJar()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None

op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                 urllib.request.HTTPCookieProcessor(jar), NoRedirect)

def req(url, data=None, headers=None, method=None):
    r = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        resp = op.open(r, timeout=15)
    except urllib.error.HTTPError as e:
        resp = e
    body = resp.read().decode("utf-8", "replace")
    print(f"{resp.status} {method or ('POST' if data else 'GET')} {url.split('?')[0]}")
    return resp.status, resp.headers.get("Location"), body

s, _, _ = req(f"{app}/auth/notice/ack", json.dumps({"noticeVersion": "DoD-NCB-standard-2026-11"}).encode(),
              {"Content-Type": "application/json", "Origin": app})
assert s == 204, "notice ack failed"
s, loc, _ = req(f"{app}/auth/login")
assert s in (302, 303) and loc and loc.startswith(creds["Keycloak"]), f"login start went to {loc}"
s, _, body = req(loc)
action = html.unescape(re.search(r'action="([^"]+)"', body).group(1))
form = urllib.parse.urlencode({"username": creds["User"], "password": creds["Password"], "credentialId": ""}).encode()
s, loc, _ = req(action, form, {"Content-Type": "application/x-www-form-urlencoded"})
assert s in (302, 303) and loc and loc.startswith(f"{app}/auth/callback"), f"IdP did not redirect to callback: {s} {loc}"
s, loc, _ = req(loc)
assert s in (302, 303), f"callback failed: {s}"
s, _, body = req(f"{app}/api/users/me")
assert s == 200, f"/api/users/me returned {s}"
me = json.loads(body)
print("logged in as:", {k: me.get(k) for k in ("username", "email", "role") if k in me} or list(me))
