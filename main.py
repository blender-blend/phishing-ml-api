import numpy as np
import joblib
import requests
from urllib.parse import urljoin
from fastapi import FastAPI
from pydantic import BaseModel
import uvicorn
from features import extract_url_features

app = FastAPI(title="ARPhishing ML API")
model = joblib.load("phishing_model.pkl")

class URLRequest(BaseModel):
    url: str

def resolve_final_url(url: str) -> str:
    """Safely inspects HTTP redirect headers (Location) without visiting the final malicious host."""
    current_url = url.strip() if url.strip().startswith(('http://', 'https://')) else 'http://' + url.strip()
    headers = {"User-Agent": "Mozilla/5.0"}

    for _ in range(5):
        try:
            response = requests.get(current_url, headers=headers, allow_redirects=False, timeout=3)
            if response.status_code in (301, 302, 303, 307, 308) and "Location" in response.headers:
                next_url = response.headers["Location"]
                if next_url.startswith("/"):
                    next_url = urljoin(current_url, next_url)
                current_url = next_url
            else:
                break
        except Exception:
            break
    return current_url

@app.get("/")
def home():
    return {"status": "ARPhishing ML Backend is running!"}

@app.post("/predict")
def predict_url(request: URLRequest):
    final_url = resolve_final_url(request.url)
    features = np.array([extract_url_features(final_url)])
    probabilities = model.predict_proba(features)[0]

    safe_prob = float(probabilities[0]) * 100
    phishing_prob = float(probabilities[1]) * 100
    is_phishing = phishing_prob >= 50.0

    return {
        "url": final_url,
        "is_phishing": is_phishing,
        "confidence": round(phishing_prob if is_phishing else safe_prob, 1)
    }

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
