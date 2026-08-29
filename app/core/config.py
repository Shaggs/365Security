from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    app_name: str = "M365 Security Advisor"
    app_env: str = "development"
    app_secret: str = "dev-change-me"
    token_encryption_key: str = ""
    base_url: str = "http://localhost:8088"
    database_url: str = "sqlite:///./data/m365sec.db"
    ms_client_id: str = ""
    ms_client_secret: str = ""
    ms_redirect_uri: str = "http://localhost:8088/auth/callback"
    ms_tenant: str = "organizations"
    scan_interval_hours: int = 24
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

settings = Settings()
