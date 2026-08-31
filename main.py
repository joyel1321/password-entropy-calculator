import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from entropy import evaluate_password
from rate_limiter import RateLimitMiddleware

app = FastAPI(
    title="Secure Password Entropy & Brute-Force Calculator",
    description=(
        "Evaluates password strength via Shannon entropy and estimates "
        "offline brute-force crack time."
    ),
    version="1.0.0",
)

# --- CORS -------------------------------------------------------------
# Configure allowed origins via env var in production (comma-separated).
# Defaults to "*" for local development convenience.
allowed_origins = os.environ.get("ALLOWED_ORIGINS", "*")
origins = [o.strip() for o in allowed_origins.split(",")] if allowed_origins != "*" else ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Custom security middleware ---------------------------------------
app.add_middleware(RateLimitMiddleware)


class PasswordPayload(BaseModel):
    password: str = Field(..., min_length=0, max_length=512)


@app.get("/")
def health_check():
    return {"status": "ok", "service": "password-entropy-calculator"}


@app.post("/api/evaluate-password")
def evaluate(payload: PasswordPayload):
    """
    Accepts a password string and returns its entropy score, detected
    character pool, and estimated offline brute-force crack time.

    The submitted password is never logged or persisted.
    """
    result = evaluate_password(payload.password)
    return result


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)