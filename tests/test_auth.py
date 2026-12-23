import time

import jwt

from conftest import ISSUER, KEY, OTHER_KEY, SECRET, token


def test_oidc_identity(gw):
    me = gw.get("/auth/me", headers={"Authorization": token("helene")}).json()
    assert me == {"id": "authelia:helene", "username": "helene", "name": "Helene", "profile": "user", "groups": [],
                  "shared_memories": []}
    assert gw.get("/auth/me", headers={"Authorization": token("sam", groups=["kids"])}).json()["profile"] == "child"


def test_bad_tokens(gw):
    assert gw.get("/auth/me").status_code == 401
    for bad in (token(aud="other"), token(key=OTHER_KEY), token(iss="https://evil"),
                token(exp=int(time.time()) - 10), token(alg="RS512").replace("RS512", "x")):
        assert gw.get("/auth/me", headers={"Authorization": bad}).status_code == 401
    # Algorithm confusion: HS256 signed with the public key, and unsigned tokens.
    from cryptography.hazmat.primitives import serialization
    pem = KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": "x", "aud": "app", "iat": now, "exp": now + 60, "preferred_username": "x"}
    for raw in (jwt.encode(claims, None, algorithm="none"),):
        assert gw.get("/auth/me", headers={"Authorization": "Bearer " + raw}).status_code == 401
    import hmac, hashlib, base64, json
    def b64(d): return base64.urlsafe_b64encode(d).rstrip(b"=").decode()
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + "." + b64(json.dumps(claims).encode())
    forged = head + "." + b64(hmac.new(pem, head.encode(), hashlib.sha256).digest())
    assert gw.get("/auth/me", headers={"Authorization": "Bearer " + forged}).status_code == 401


def test_admin_needs_second_factor(gw):
    assert gw.get("/auth/me", headers={"Authorization": token("alice", groups=["admins"])}).status_code == 401
    assert gw.get("/auth/me", headers={"Authorization": token("alice", groups=["admins"], amr=None)}).status_code == 401
    ok = gw.get("/auth/me", headers={"Authorization": token("alice", groups=["admins"], amr=["pwd", "otp"])})
    assert ok.json()["profile"] == "admin"
    # A test account of an exempt group is an administrator without a second factor; the others still need one.
    assert gw.get("/auth/me", headers={"Authorization": token("tester", groups=["testers"])}).json()["profile"] == "admin"


def test_forward_auth(gw):
    h = {"Remote-User": "helene", "Remote-Name": "Hélène".encode(), "Remote-Groups": "admins,x"}
    assert gw.get("/auth/me", headers=h).status_code == 401                                   # no secret
    assert gw.get("/auth/me", headers={**h, "X-Airanis-Proxy-Secret": "wrong" * 8}).status_code == 401
    me = gw.get("/auth/me", headers={**h, "X-Airanis-Proxy-Secret": SECRET}).json()
    assert me["id"] == "authelia:helene" and me["name"] == "Hélène" and me["profile"] == "admin"
    # With an Authorization header, the token decides, never the forwarded user.
    me = gw.get("/auth/me", headers={**h, "X-Airanis-Proxy-Secret": SECRET, "Authorization": token("bob")}).json()
    assert me["id"] == "authelia:bob"


def test_denied_groups_are_refused(gw):
    # A guest account (published pages only) gets nothing here, whatever else its token says.
    assert gw.get("/auth/me", headers={"Authorization": token("ami", groups=["guests"])}).status_code == 403
    assert gw.get("/auth/me", headers={"Authorization": token("ami", groups=["guests", "admins"], amr=["otp"])}).status_code == 403
