from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="KEV_", extra="ignore")

    db_path: Path = Path("data/kev.sqlite")

    cisa_kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    nvd_api_base: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str | None = None
    vulncheck_api_url: str = "https://api.vulncheck.com/v3/index/vulncheck-kev"
    vulncheck_api_key: str | None = None

    refresh_cron_day: int = 1
    refresh_cron_hour: int = 3

    cors_allow_origins: list[str] = ["*"]


settings = Settings()
