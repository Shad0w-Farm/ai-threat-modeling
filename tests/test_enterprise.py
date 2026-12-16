"""Auth/RBAC, SSO proxy headers, hashed key files, saved analyses, backup/restore and the admin CLI."""

from __future__ import annotations

import sqlite3

import pytest
import yaml

from aitm import cli
from aitm.auth import AuthConfigError, Authenticator, AuthSettings, hash_key
from aitm.store import SCHEMA_VERSION, Store, StoreError, restore

from .conftest import EXAMPLES
from .test_api import make_client

VIEW = "viewer-key-0123456789"
ANALYST = "analyst-key-0123456789"
ADMIN = "admin-key-0123456789abc"
KEYS = [f"v:viewer:{VIEW}", f"a:analyst:{ANALYST}", f"root:admin:{ADMIN}"]
MODEL = (EXAMPLES / "web-shop.yaml").read_text(encoding="utf-8")


def h(key: str) -> dict:
    return {"x-api-key": key}


# ---------------------------------------------------------------- auth settings
def test_bare_key_gets_default_role():
    s = AuthSettings.from_env({"AITM_API_KEYS": "plain-key-0123456789", "AITM_API_KEY_DEFAULT_ROLE": "viewer"})
    who = Authenticator(s).identify({"x-api-key": "plain-key-0123456789"})
    assert (who.name, who.role, who.method) == ("key1", "viewer", "api_key")


def test_bearer_token_is_accepted():
    a = Authenticator(AuthSettings.from_env({"AITM_API_KEYS": "ci:analyst:plain-key-0123456789"}))
    assert a.identify({"authorization": "Bearer plain-key-0123456789"}).name == "ci"
    assert a.identify({"authorization": "Basic plain-key-0123456789"}) is None
    assert a.identify({"authorization": "Bearer wrong-key-0123456789"}) is None


@pytest.mark.parametrize(
    "env, msg",
    [
        ({"AITM_API_KEYS": "short"}, "16 characters"),
        ({"AITM_API_KEYS": "x:superuser:0123456789abcdef"}, "unknown role"),
        ({"AITM_API_KEYS": "bad name:viewer:0123456789abcdef"}, "invalid key name"),
        ({"AITM_AUTH_PROXY_HEADER": "x-forwarded-email"}, "AITM_TRUST_PROXY"),
        ({"AITM_REQUIRE_AUTH": "1"}, "no API keys"),
        ({"AITM_ROLE_MAP": "admins"}, "group=role"),
    ],
)
def test_bad_auth_config_fails_fast(env, msg):
    with pytest.raises(AuthConfigError, match=msg):
        AuthSettings.from_env(env)


def test_keys_file(tmp_path):
    f = tmp_path / "keys.yaml"
    f.write_text(yaml.safe_dump({"keys": [{"name": "ci", "role": "analyst", "sha256": hash_key(ANALYST)}]}))
    s = AuthSettings.from_env({"AITM_API_KEYS_FILE": str(f)})
    assert Authenticator(s).identify(h(ANALYST)).name == "ci"
    assert Authenticator(s).identify(h("nope-0123456789abcdef")) is None
    f.write_text(yaml.safe_dump([{"name": "ci", "role": "analyst", "sha256": "zz"}]))
    with pytest.raises(AuthConfigError, match="invalid sha256"):
        AuthSettings.from_env({"AITM_API_KEYS_FILE": str(f)})
    f.write_text("[{name: ci}]")
    with pytest.raises(AuthConfigError, match="needs name, role"):
        AuthSettings.from_env({"AITM_API_KEYS_FILE": str(f)})
    with pytest.raises(AuthConfigError, match="cannot read"):
        AuthSettings.from_env({"AITM_API_KEYS_FILE": str(tmp_path / "missing.yaml")})
    f.write_text("just text")
    with pytest.raises(AuthConfigError, match="expected a list"):
        AuthSettings.from_env({"AITM_API_KEYS_FILE": str(f)})


def test_proxy_sso_roles():
    s = AuthSettings.from_env(
        {
            "AITM_TRUST_PROXY": "1",
            "AITM_AUTH_PROXY_HEADER": "X-Forwarded-Email",
            "AITM_AUTH_PROXY_GROUPS_HEADER": "X-Forwarded-Groups",
            "AITM_ROLE_MAP": "secops=admin,devs=analyst",
        }
    )
    a = Authenticator(s)
    assert a.identify({}) is None
    who = a.identify({"x-forwarded-email": "dev@example.com", "x-forwarded-groups": "devs,secops"})
    assert (who.name, who.role, who.method) == ("dev@example.com", "admin", "proxy")
    assert a.identify({"x-forwarded-email": "guest@example.com"}).role == "viewer"


# ---------------------------------------------------------------- RBAC over HTTP
def test_rbac_matrix(tmp_path):
    c = make_client(api_keys=KEYS, db_path=str(tmp_path / "aitm.db"))
    body = {"model_yaml": MODEL}
    assert c.get("/api/v1/rules", headers=h(VIEW)).status_code == 200
    assert c.post("/api/v1/analyze", json=body, headers=h(VIEW)).status_code == 403
    assert c.post("/api/v1/analyze", json=body, headers=h(ANALYST)).status_code == 200
    saved = c.post("/api/v1/analyses", json={**body, "name": "shop v1"}, headers=h(ANALYST))
    assert saved.status_code == 201
    rid = saved.json()["id"]
    assert saved.json()["created_by"] == "a"
    assert c.delete(f"/api/v1/analyses/{rid}", headers=h(ANALYST)).status_code == 403
    assert c.get(f"/api/v1/analyses/{rid}", headers=h(VIEW)).json()["name"] == "shop v1"
    assert c.delete(f"/api/v1/analyses/{rid}", headers=h(ADMIN)).status_code == 204
    assert c.get(f"/api/v1/analyses/{rid}", headers=h(VIEW)).status_code == 404
    info = c.get("/api/v1/info", headers=h(ADMIN)).json()
    assert info["user"] == {"name": "root", "role": "admin", "method": "api_key"}
    assert info["storage"] is True


def test_saved_analyses_flow(tmp_path):
    c = make_client(db_path=str(tmp_path / "aitm.db"))  # laptop mode: anonymous admin
    ids = [c.post("/api/v1/analyses", json={"model_yaml": MODEL}).json()["id"] for _ in range(3)]
    listing = c.get("/api/v1/analyses?limit=2").json()
    assert listing["total"] == 3 and len(listing["items"]) == 2
    assert c.get("/api/v1/analyses?q=shop").json()["items"]
    assert c.get("/api/v1/analyses?q=%25_nomatch").json()["items"] == []
    md = c.get(f"/api/v1/analyses/{ids[0]}/report?format=markdown")
    assert md.status_code == 200 and md.text.startswith("#")
    assert c.get(f"/api/v1/analyses/{ids[0]}/report?format=sarif").json()["version"] == "2.1.0"
    assert c.get("/api/v1/analyses/not-hex!/report").status_code == 404
    assert c.delete("/api/v1/analyses/abc").status_code == 404
    assert c.get("/readyz").json()["storage"] is True


def test_storage_disabled_is_clear():
    c = make_client()
    r = c.get("/api/v1/analyses")
    assert r.status_code == 404 and "AITM_DB_PATH" in r.json()["detail"]
    assert c.get("/api/v1/info").json()["storage"] is False


# ---------------------------------------------------------------- store internals
def test_store_retention_backup_restore(tmp_path):
    db = tmp_path / "live.db"
    st = Store(db, retention_days=30)
    assert st.version() == SCHEMA_VERSION and st.migrate() == 0
    c = make_client(db_path=str(db))
    c.post("/api/v1/analyses", json={"model_yaml": MODEL})
    st._db.execute("UPDATE analyses SET created_at='2000-01-01T00:00:00+00:00'")
    assert st.purge() == 1 and st.count() == 0
    c.post("/api/v1/analyses", json={"model_yaml": MODEL})
    bak = st.backup(tmp_path / "bak" / "aitm.db")
    with pytest.raises(StoreError, match="already exists"):
        st.backup(bak)
    target = tmp_path / "restored.db"
    restore(bak, target)
    assert Store(target).count() == 1


def test_store_refuses_newer_schema(tmp_path):
    db = tmp_path / "future.db"
    con = sqlite3.connect(db)
    con.execute(f"PRAGMA user_version={SCHEMA_VERSION + 5}")
    con.close()
    with pytest.raises(StoreError, match="newer than this app"):
        Store(db)
    with pytest.raises(StoreError, match="newer than this app"):
        restore(db, tmp_path / "x.db")


# ---------------------------------------------------------------- CLI
def test_cli_keygen_and_check_config(capsys, monkeypatch, tmp_path):
    assert cli.main(["keygen", "--name", "ci", "--role", "viewer"]) == 0
    out = capsys.readouterr().out
    key = next(line[2:] for line in out.splitlines() if line.startswith("# aitm_"))
    entry = yaml.safe_load("\n".join(line for line in out.splitlines() if not line.startswith("#")))[0]
    assert entry["sha256"] == hash_key(key) and entry["role"] == "viewer"

    monkeypatch.setenv("AITM_DB_PATH", str(tmp_path / "a.db"))
    monkeypatch.setenv("AITM_API_KEYS", f"ci:analyst:{ANALYST}")
    assert cli.main(["check-config"]) == 0
    assert "api keys: 1" in capsys.readouterr().out
    monkeypatch.setenv("AITM_REQUIRE_AUTH", "1")
    monkeypatch.setenv("AITM_API_KEYS", "")
    assert cli.main(["check-config"]) == 2


def test_cli_db(capsys, monkeypatch, tmp_path):
    monkeypatch.delenv("AITM_DB_PATH", raising=False)
    assert cli.main(["db", "migrate"]) == 2
    db = tmp_path / "a.db"
    assert cli.main(["db", "migrate", "--db", str(db)]) == 0
    assert cli.main(["db", "backup", str(tmp_path / "b.db"), "--db", str(db)]) == 0
    assert cli.main(["db", "backup", str(tmp_path / "b.db"), "--db", str(db)]) == 2  # exists
    assert cli.main(["db", "restore", str(tmp_path / "b.db"), "--db", str(tmp_path / "c.db")]) == 0
    assert "restored" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["db", "backup", "--db", str(db)])
