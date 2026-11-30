"""Tests for secret validation, the production startup check, scripts/generate_env.py and the
"database encrypted with a different key" startup guard.

No fixed secret strings: every secret is generated randomly at run time. Legacy public values are
rebuilt from prefix fragments so the repository never contains them as one literal.
"""

import base64
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.core.init_db as init_db_module
import app.main as main_module
from app.core.config import SecretConfigError, Settings, settings
from app.core.database import Base
from app.core.init_db import check_encryption_key_matches_database
from app.core.security import decrypt_data, encrypt_data, get_fernet
from app.models.models import Offer, User

PROJECT_ROOT = Path(__file__).resolve().parent.parent
GENERATE_ENV_SCRIPT = PROJECT_ROOT / "scripts" / "generate_env.py"
REQUIRED = ("JWT_SECRET", "VERIFICATION_SECRET", "ENCRYPTION_KEY")


def fernet_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


def good_values() -> dict[str, str]:
    return {
        "JWT_SECRET": secrets.token_hex(32),
        "VERIFICATION_SECRET": secrets.token_hex(32),
        "ENCRYPTION_KEY": fernet_key(),
    }


def load(**overrides) -> Settings:
    values = good_values()
    values.update(overrides)
    return Settings(_env_file=None, **values)


# Legacy public values: (field, prefix fragments). Each is padded with random data so a rejection can
# only be due to the legacy prefix, not due to length.
LEGACY_PREFIXES = [
    ("8Lxj", "ZAeF"),
    ("offertrust-insecure-", "dev-secret-key"),
    ("offertrust-dev-", "verification-secret-key-32chars"),
    ("offertrust-dev-", "csrf-secret"),
    ("ci-", "test-secret-key"),
    ("ci-", "jwt-secret-key"),
    ("ci-", "verification-secret-key"),
    ("ci-", "csrf-secret-key"),
]


def legacy_value(parts: tuple[str, str], *, as_fernet: bool = False) -> str:
    prefix = "".join(parts)
    if as_fernet:
        # Keep it a structurally valid Fernet key so only the legacy check can reject it
        return prefix + fernet_key()[len(prefix):]
    return prefix + secrets.token_hex(32)


# --------------------------------------------------------------------------- config validation


@pytest.mark.parametrize("environment", ["development", "production"])
@pytest.mark.parametrize("name", REQUIRED)
def test_missing_required_secret_names_the_variable(name, environment):
    with pytest.raises(SecretConfigError) as exc:
        load(ENVIRONMENT=environment, **{name: ""})
    assert name in str(exc.value)
    assert "python scripts/generate_env.py" in str(exc.value)


def test_all_missing_secrets_are_listed_together():
    with pytest.raises(SecretConfigError) as exc:
        Settings(_env_file=None, JWT_SECRET="", VERIFICATION_SECRET="", ENCRYPTION_KEY="")
    for name in REQUIRED:
        assert name in str(exc.value)


@pytest.mark.parametrize("name", ["JWT_SECRET", "VERIFICATION_SECRET"])
def test_secret_shorter_than_32_chars_rejected(name):
    short = secrets.token_hex(15)  # 30 chars
    assert len(short) < 32
    with pytest.raises(SecretConfigError) as exc:
        load(**{name: short})
    assert name in str(exc.value)
    assert short not in str(exc.value)


def test_secret_of_exactly_32_chars_accepted():
    cfg = load(JWT_SECRET=secrets.token_hex(16), VERIFICATION_SECRET=secrets.token_hex(16))
    assert len(cfg.JWT_SECRET) == 32


@pytest.mark.parametrize(
    "bad_key",
    [
        "not-a-fernet-key-but-definitely-long-enough-to-pass-length",  # not valid base64 of 32 bytes
        base64.urlsafe_b64encode(os.urandom(16)).decode() * 2,  # valid base64, wrong decoded size
        base64.urlsafe_b64encode(os.urandom(64)).decode(),  # valid base64, too many bytes
        "!" * 44,
    ],
)
def test_invalid_fernet_encryption_key_rejected(bad_key):
    with pytest.raises(SecretConfigError) as exc:
        load(ENCRYPTION_KEY=bad_key)
    assert "ENCRYPTION_KEY" in str(exc.value)
    assert "Fernet" in str(exc.value)
    assert bad_key not in str(exc.value)


@pytest.mark.parametrize("parts", LEGACY_PREFIXES, ids=[f"legacy{i}" for i in range(len(LEGACY_PREFIXES))])
@pytest.mark.parametrize("name", ["JWT_SECRET", "VERIFICATION_SECRET", "ENCRYPTION_KEY", "CSRF_SECRET"])
def test_old_public_values_are_rejected(name, parts):
    value = legacy_value(parts, as_fernet=(name == "ENCRYPTION_KEY"))
    assert len(value) >= 32
    with pytest.raises(SecretConfigError) as exc:
        load(**{name: value})
    assert name in str(exc.value)
    assert "previously published" in str(exc.value)
    assert value not in str(exc.value)


@pytest.mark.parametrize("name", ["JWT_SECRET", "VERIFICATION_SECRET", "ENCRYPTION_KEY", "CSRF_SECRET"])
def test_replace_with_placeholder_rejected(name):
    placeholder = "replace-with-" + secrets.token_hex(32)
    with pytest.raises(SecretConfigError) as exc:
        load(**{name: placeholder})
    assert name in str(exc.value)
    assert "placeholder" in str(exc.value)
    assert placeholder not in str(exc.value)


@pytest.mark.parametrize("environment", ["development", "production"])
def test_valid_secrets_load_successfully(environment):
    values = good_values()
    cfg = Settings(_env_file=None, ENVIRONMENT=environment, **values)
    assert values["JWT_SECRET"] == cfg.JWT_SECRET
    assert cfg.encryption_key == values["ENCRYPTION_KEY"]
    assert cfg.jwt_secret_key == values["JWT_SECRET"]
    Fernet(cfg.encryption_key.encode())  # really usable


def test_csrf_secret_is_optional_but_validated_when_set():
    assert load(CSRF_SECRET="").CSRF_SECRET == ""
    assert load(CSRF_SECRET=secrets.token_hex(32)).CSRF_SECRET
    with pytest.raises(SecretConfigError, match="CSRF_SECRET"):
        load(CSRF_SECRET="too-short")


def test_error_message_never_contains_secret_values():
    values = {
        "JWT_SECRET": "short-" + secrets.token_hex(4),
        "VERIFICATION_SECRET": "replace-with-" + secrets.token_hex(8),
        "ENCRYPTION_KEY": "bad-" + secrets.token_hex(8),
    }
    with pytest.raises(SecretConfigError) as exc:
        Settings(_env_file=None, **values)
    message = str(exc.value)
    for name, value in values.items():
        assert name in message
        assert value not in message


def test_encryption_key_has_no_fallback(monkeypatch):
    cfg = load()
    # No legacy fallback settings exist any more
    assert "FERNET_KEY" not in Settings.model_fields
    assert "SECRET_KEY" not in Settings.model_fields
    assert not hasattr(cfg, "FERNET_KEY")
    assert not hasattr(cfg, "SECRET_KEY")
    # Emptying the key must raise, never silently return some other key
    monkeypatch.setattr(cfg, "ENCRYPTION_KEY", "")
    with pytest.raises(SecretConfigError, match="ENCRYPTION_KEY"):
        _ = cfg.encryption_key
    monkeypatch.setattr(cfg, "JWT_SECRET", "")
    with pytest.raises(SecretConfigError, match="JWT_SECRET"):
        _ = cfg.jwt_secret_key


def test_get_fernet_uses_only_encryption_key(monkeypatch):
    key = fernet_key()
    monkeypatch.setattr(settings, "ENCRYPTION_KEY", key)
    assert get_fernet().decrypt(Fernet(key.encode()).encrypt(b"x")) == b"x"
    monkeypatch.setattr(settings, "ENCRYPTION_KEY", "")
    with pytest.raises(SecretConfigError):
        get_fernet()


def _child_env(overrides: dict[str, str] | None = None) -> dict[str, str]:
    """Copy of the real environment (Windows needs SYSTEMROOT etc. to start Python), with the secret
    variables under test removed and then overridden. DATABASE_URL is also dropped: conftest points it at
    a shared throwaway database written with the suite's own key, which a child using freshly generated
    secrets must not open (the generated .env provides its own DATABASE_URL)."""
    dropped = (*REQUIRED, "CSRF_SECRET", "DATABASE_URL")
    child = {k: v for k, v in os.environ.items() if k not in dropped}
    child.update(overrides or {})
    return child


def _run_python(code: str, cwd: Path, env: dict[str, str]):
    """Run python from a directory that has no .env, with only the secret variables controlled."""
    full_env = _child_env(env)
    bootstrap = f"import sys; sys.path.insert(0, {str(PROJECT_ROOT)!r}); {code}"
    return subprocess.run(
        [sys.executable, "-c", bootstrap], cwd=cwd, env=full_env, capture_output=True, text=True, timeout=120
    )


def test_import_app_without_secrets_fails_with_clear_message(tmp_path):
    result = _run_python("import app.main", tmp_path, {})
    assert result.returncode != 0
    output = result.stdout + result.stderr
    for name in REQUIRED:
        assert name in output
    assert "python scripts/generate_env.py" in output


def test_import_app_with_bad_secret_does_not_print_value(tmp_path):
    bad = "short-" + secrets.token_hex(6)
    env = {**{k: v for k, v in good_values().items() if k != "JWT_SECRET"}, "JWT_SECRET": bad}
    result = _run_python("import app.main", tmp_path, env)
    assert result.returncode != 0
    output = result.stdout + result.stderr
    assert "JWT_SECRET" in output
    assert bad not in output
    for value in env.values():
        assert value not in output


# --------------------------------------------------------------------------- lifespan (main.py)


async def test_lifespan_production_fails_when_secrets_missing(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "JWT_SECRET", "")
    monkeypatch.setattr(settings, "ENCRYPTION_KEY", "")
    monkeypatch.setattr(settings, "VERIFICATION_SECRET", "")
    called = []
    monkeypatch.setattr(main_module, "init_db_and_seed", lambda: called.append("seed"))

    with pytest.raises(RuntimeError) as exc:
        async with main_module.lifespan(main_module.app):
            pass
    message = str(exc.value)
    assert "FATAL" in message
    for name in REQUIRED:
        assert name in message
    assert "python scripts/generate_env.py" in message
    assert called == []  # never reached the database


async def test_lifespan_production_rejects_legacy_value(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    legacy = legacy_value(LEGACY_PREFIXES[2])
    monkeypatch.setattr(settings, "VERIFICATION_SECRET", legacy)
    with pytest.raises(RuntimeError, match="VERIFICATION_SECRET") as exc:
        async with main_module.lifespan(main_module.app):
            pass
    assert legacy not in str(exc.value)


async def test_lifespan_production_passes_when_secrets_present(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    for name, value in good_values().items():
        monkeypatch.setattr(settings, name, value)
    called = []
    monkeypatch.setattr(main_module, "init_db_and_seed", lambda: called.append("seed"))
    monkeypatch.setattr(main_module, "check_encryption_key_matches_database", lambda: called.append("check"))
    monkeypatch.setattr(main_module.Base.metadata, "create_all", lambda bind=None, **kw: called.append("tables"))

    async with main_module.lifespan(main_module.app):
        pass
    assert called == ["tables", "check", "seed"]


# --------------------------------------------------------------------------- scripts/generate_env.py


@pytest.fixture
def project_copy(tmp_path):
    """A minimal copy of the project root with just the script and .env.example."""
    root = tmp_path / "proj"
    (root / "scripts").mkdir(parents=True)
    shutil.copy(GENERATE_ENV_SCRIPT, root / "scripts" / "generate_env.py")
    shutil.copy(PROJECT_ROOT / ".env.example", root / ".env.example")
    return root


def run_generator(root: Path, *args: str):
    return subprocess.run(
        [sys.executable, str(root / "scripts" / "generate_env.py"), *args],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=60,
    )


def parse_env(path: Path) -> dict[str, str]:
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, raw = line.partition("=")
            values[key.strip()] = raw.split(" #")[0].strip().strip('"')
    return values


def test_generate_env_creates_env_with_all_secret_names(project_copy):
    result = run_generator(project_copy)
    assert result.returncode == 0, result.stderr
    values = parse_env(project_copy / ".env")
    for name in (*REQUIRED, "CSRF_SECRET"):
        assert values[name], f"{name} was not set"
        assert name in result.stdout
    assert Fernet(values["ENCRYPTION_KEY"].encode())  # valid Fernet key
    assert len(values["JWT_SECRET"]) == 64
    # Non-secret settings are carried over from .env.example
    assert values["PROJECT_NAME"] == "OFFERtrust"
    # The generated file satisfies the app's own validation
    Settings(_env_file=project_copy / ".env")


def test_generate_env_values_differ_between_runs(project_copy):
    assert run_generator(project_copy).returncode == 0
    first = parse_env(project_copy / ".env")
    assert run_generator(project_copy, "--force").returncode == 0
    second = parse_env(project_copy / ".env")
    for name in (*REQUIRED, "CSRF_SECRET"):
        assert first[name] != second[name]
    # and the secrets within one file differ from each other
    assert len({first[n] for n in (*REQUIRED, "CSRF_SECRET")}) == 4


def test_generate_env_refuses_to_overwrite_existing_env(project_copy):
    env_file = project_copy / ".env"
    env_file.write_text("JWT_SECRET=keep-me\n", encoding="utf-8")
    result = run_generator(project_copy)
    assert result.returncode != 0
    assert "already exists" in result.stderr
    assert env_file.read_text(encoding="utf-8") == "JWT_SECRET=keep-me\n"
    # --force does overwrite
    assert run_generator(project_copy, "--force").returncode == 0
    assert "keep-me" not in env_file.read_text(encoding="utf-8")


def test_generate_env_never_prints_secret_values(project_copy):
    result = run_generator(project_copy)
    values = parse_env(project_copy / ".env")
    output = result.stdout + result.stderr
    for name in (*REQUIRED, "CSRF_SECRET"):
        assert values[name] not in output
        assert name in output


def test_generated_env_lets_the_app_start(project_copy):
    assert run_generator(project_copy).returncode == 0
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            f"import sys; sys.path.insert(0, {str(PROJECT_ROOT)!r}); "
            "from fastapi.testclient import TestClient; from app.main import app; "
            "c = TestClient(app).__enter__(); r = c.get('/health'); print(r.status_code)",
        ],
        cwd=project_copy,
        env=_child_env(),
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.stdout.strip().endswith("200"), result.stderr


# --------------------------------------------------------------------------- DB encrypted with another key


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """A throwaway database wired into the startup path."""
    engine = create_engine(f"sqlite:///{tmp_path / 'startup.db'}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(main_module, "engine", engine)
    monkeypatch.setattr(init_db_module, "engine", engine)
    monkeypatch.setattr(init_db_module, "SessionLocal", session_factory)
    yield engine, session_factory
    engine.dispose()


def add_encrypted_offer(session_factory, key: str):
    """Insert an offer whose encrypted columns are written with `key`."""
    from app.core.security import hash_password

    with session_factory() as session:
        user = User(
            email=f"{secrets.token_hex(4)}@example.test",
            hashed_password=hash_password("Sup3rSecretPass!"),
            full_name="Key Test",
            role="candidate",
        )
        session.add(user)
        session.flush()
        fernet = Fernet(key.encode())
        session.add(
            Offer(
                candidate_id=user.id,
                company_name="Key Test Corp",
                job_title="Tester",
                file_sha256="0" * 64,
                file_name="offer.txt",
                file_path="uploads/offer.txt",
                mime_type="text/plain",
                file_size_bytes=10,
                encrypted_compensation=fernet.encrypt(b'{"ctc": "1"}').decode(),
                extracted_json_encrypted=fernet.encrypt(b'{"role": "x"}').decode(),
            )
        )
        session.commit()


async def run_startup():
    async with main_module.lifespan(main_module.app):
        pass


def test_decrypt_with_wrong_key_raises_invalid_token(monkeypatch):
    """Documents today's behavior: a wrong key makes decrypt_data raise InvalidToken."""
    from cryptography.fernet import InvalidToken

    monkeypatch.setattr(settings, "ENCRYPTION_KEY", fernet_key())
    token = encrypt_data("secret payload")
    monkeypatch.setattr(settings, "ENCRYPTION_KEY", fernet_key())
    with pytest.raises(InvalidToken):
        decrypt_data(token)


async def test_startup_passes_on_empty_database(temp_db):
    await run_startup()  # creates tables, nothing encrypted yet, then seeds with the current key
    # The check itself does nothing on a database with no rows at all
    engine, session_factory = temp_db
    with session_factory() as session:
        session.query(Offer).delete()
        session.commit()
    check_encryption_key_matches_database()


async def test_startup_check_noop_when_no_encrypted_values(temp_db):
    engine, session_factory = temp_db
    Base.metadata.create_all(bind=engine)
    with session_factory() as session:
        session.add(User(email="plain@example.test", hashed_password="x", full_name="Plain", role="candidate"))
        session.commit()
    check_encryption_key_matches_database()  # must not raise


async def test_startup_fails_clearly_when_database_encrypted_with_different_key(temp_db, monkeypatch):
    engine, session_factory = temp_db
    Base.metadata.create_all(bind=engine)
    key_a, key_b = fernet_key(), fernet_key()
    add_encrypted_offer(session_factory, key_a)

    monkeypatch.setattr(settings, "ENCRYPTION_KEY", key_b)
    with pytest.raises(RuntimeError) as exc:
        await run_startup()
    message = str(exc.value)
    assert "different ENCRYPTION_KEY" in message
    assert "restore the original ENCRYPTION_KEY" in message
    assert "delete offertrust.db" in message
    # No key and no ciphertext may leak
    assert key_a not in message and key_b not in message
    with session_factory() as session:
        for column in (Offer.encrypted_compensation, Offer.extracted_json_encrypted):
            assert session.query(column).first()[0] not in message


async def test_startup_passes_when_database_encrypted_with_same_key(temp_db, monkeypatch):
    engine, session_factory = temp_db
    Base.metadata.create_all(bind=engine)
    key_a = fernet_key()
    add_encrypted_offer(session_factory, key_a)

    monkeypatch.setattr(settings, "ENCRYPTION_KEY", key_a)
    await run_startup()  # must not raise
