import os
from datetime import timedelta


class Config:
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(minutes=15)
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=7)
    RATELIMIT_HEADERS_ENABLED = True
    JSON_SORT_KEYS = False
    MAX_CONTENT_LENGTH = 512 * 1024
    LAB_MODE = False
    JWT_ALGORITHM = "HS256"
    JWT_DECODE_LEEWAY = 0
    JWT_ENCODE_ISSUER = "secure-api-framework"
    JWT_DECODE_ISSUER = "secure-api-framework"

    @staticmethod
    def from_environment(lab=False):
        secret = os.getenv("LAB_SECRET_KEY" if lab else "SECRET_KEY")
        jwt_secret = os.getenv("LAB_JWT_SECRET_KEY" if lab else "JWT_SECRET_KEY")
        if not secret or not jwt_secret or secret.startswith("replace-") or jwt_secret.startswith("replace-"):
            prefix = "LAB_" if lab else ""
            raise RuntimeError(f"Set unique {prefix}SECRET_KEY and {prefix}JWT_SECRET_KEY in the environment")
        if len(secret) < 32 or len(jwt_secret) < 32:
            raise RuntimeError("Signing secrets must contain at least 32 characters")
        database = os.getenv("LAB_DATABASE_URL" if lab else "DATABASE_URL")
        if not database:
            database = "sqlite:///lab.sqlite" if lab else "sqlite:///secure.sqlite"
        if lab and not database.startswith("sqlite:"):
            raise RuntimeError("The lab requires an isolated SQLite database")
        if lab and database == os.getenv("DATABASE_URL", "sqlite:///secure.sqlite"):
            raise RuntimeError("Lab and secure mode must use different databases")
        return {
            "SECRET_KEY": secret,
            "JWT_SECRET_KEY": jwt_secret,
            "SQLALCHEMY_DATABASE_URI": database,
            "CORS_ORIGINS": os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(","),
            "LAB_MODE": lab,
            "JWT_ENCODE_ISSUER": "secure-api-framework-lab" if lab else "secure-api-framework",
            "JWT_DECODE_ISSUER": "secure-api-framework-lab" if lab else "secure-api-framework",
        }
