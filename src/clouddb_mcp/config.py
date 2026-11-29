from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql://admin:devpassword@localhost:5432/app_prod_sim"
    max_sql_rows: int = 100
    sql_timeout_ms: int = 3000
    redact_pii: bool = True
    audit_log_path: str = "logs/audit.jsonl"

    aws_endpoint_url: str | None = "http://localhost:4566"
    aws_default_region: str = "us-east-1"
    aws_access_key_id: str = "test"
    aws_secret_access_key: str = "test"


settings = Settings()
