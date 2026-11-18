from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Repository-root .env shared with Docker Compose (this file is app/core/config.py);
# a .env in the working directory takes precedence.
ROOT_ENV_FILE = Path(__file__).resolve().parents[3] / ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(ROOT_ENV_FILE, ".env"), extra="ignore")

    # Compose-level variables, used to derive localhost URLs when running outside Docker.
    postgres_password: SecretStr = SecretStr("triage_dev")
    postgres_port: int = 5432
    s3_port: int = 8333

    database_url: str = ""
    redis_url: str = "redis://localhost:6379/0"
    s3_endpoint_url: str = ""
    s3_access_key: str = "triage-local"
    s3_secret_key: SecretStr = SecretStr("triage-local-development-only")
    s3_bucket: str = "source-artifacts"
    s3_region: str = "us-east-1"
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Scan profiles: manifest paths relative to triage_root, which holds tools/, profiles/,
    # rules/ and the pinned experiments/ files. The repository root locally; set in the worker
    # image. scan_profile is the default for scans that name no profile.
    triage_root: Path = ROOT_ENV_FILE.parent
    scan_profile: str = "profiles/command-injection-v0.1/profile.json"
    scan_profiles: dict[str, str] = {
        "command-injection-v0.1": "profiles/command-injection-v0.1/profile.json",
        "command-injection-v0.2": "profiles/command-injection-v0.2/profile.json",
        "command-injection-v0.3": "profiles/command-injection-v0.3/profile.json",
        "command-injection-v0.4": "profiles/command-injection-v0.4/profile.json",
        "path-traversal-v0.2": "profiles/path-traversal-v0.2/profile.json",
        "multi-cwe-v0.1": "profiles/multi-cwe-v0.1/profile.json",
        "multi-cwe-v0.2": "profiles/multi-cwe-v0.2/profile.json",
        "multi-cwe-v0.3": "profiles/multi-cwe-v0.3/profile.json",
        "multi-cwe-v0.4": "profiles/multi-cwe-v0.4/profile.json",
        "multi-cwe-v0.5": "profiles/multi-cwe-v0.5/profile.json",
        "multi-cwe-v0.6": "profiles/multi-cwe-v0.6/profile.json",
        "multi-cwe-v0.7": "profiles/multi-cwe-v0.7/profile.json",
        "multi-cwe-v0.8": "profiles/multi-cwe-v0.8/profile.json",
        "multi-cwe-v0.9": "profiles/multi-cwe-v0.9/profile.json",
    }
    # CodeQL bundle directory; query packs live under qlpacks/ (tools/install-scanners.sh).
    codeql_home: Path = Path("/opt/codeql")
    scanner_workers: int = Field(default=2, ge=1, le=2)
    artifact_upload_workers: int = Field(default=4, ge=1, le=8)

    @model_validator(mode="after")
    def derive_local_urls(self) -> "Settings":
        if not self.database_url:
            password = quote(self.postgres_password.get_secret_value(), safe="")
            self.database_url = (
                f"postgresql+psycopg://triage:{password}@localhost:{self.postgres_port}/triage"
            )
        if not self.s3_endpoint_url:
            self.s3_endpoint_url = f"http://localhost:{self.s3_port}"
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
