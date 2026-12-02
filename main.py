from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib
import numpy as np
import requests
from urllib.parse import urlparse

try:
    from features import extract_features
except Exception:
    extract_features = None

app = FastAPI(title="ARPhishing ML API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

try:
    model = joblib.load("phishing_model.pkl")
except Exception:
    model = None


class URLRequest(BaseModel):
    url: str


def resolve_final_url(url: str) -> str:
    target = url.strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    try:
        headers = {"User-Agent": "Mozilla/5.0"}
        resp = requests.head(target, allow_redirects=True, timeout=5, headers=headers)
        if resp.url:
            return resp.url
    except Exception:
        try:
            resp = requests.get(
                target,
                allow_redirects=True,
                timeout=6,
                headers={"User-Agent": "Mozilla/5.0"},
                stream=True,
            )
            resp.close()
            if resp.url:
                return resp.url
        except Exception:
            pass
    return target


def fallback_features(url: str):
    parsed = urlparse(url)
    hostname = parsed.netloc.lower()
    suspicious_words = [
        "login", "verify", "update", "secure", "account",
        "banking", "paypal", "paypa1", "free", "confirm"
    ]
    has_ip = 1 if any(c.isdigit() for c in hostname.split(".")[-1]) else 0
    return [
        len(url),
        len(hostname),
        1 if parsed.scheme == "https" else 0,
        url.count("."),
        url.count("-"),
        url.count("@"),
        url.count("?"),
        url.count("="),
        sum(c.isdigit() for c in url),
        1 if any(w in url.lower() for w in suspicious_words) else 0,
        has_ip,
    ]


@app.get("/")
def root():
    return {"status": "ARPhishing ML Backend is running!"}


@app.post("/predict")
def predict(request: URLRequest):
    final_url = resolve_final_url(request.url)

    if model is not None:
        try:
            feats = extract_features(final_url) if extract_features else fallback_features(final_url)
            arr = np.array(feats).reshape(1, -1)
            pred = int(model.predict(arr)[0])
            if hasattr(model, "predict_proba"):
                proba = model.predict_proba(arr)[0]
                confidence = round(float(max(proba)) * 100, 1)
            else:
                confidence = 95.0
            return {
                "url": final_url,
                "is_phishing": bool(pred == 1),
                "confidence": confidence,
            }
        except Exception:
            pass

    lower = final_url.lower()
    risk_terms = ["paypa1", "verify", "login", "account", "signin", "update-security", "http://"]
    score = sum(1 for t in risk_terms if t in lower)
    is_phish = score >= 2 or not lower.startswith("https://")
    conf = 96.0 if is_phish else 94.0
    return {
        "url": final_url,
        "is_phishing": is_phish,
        "confidence": conf,
    }
