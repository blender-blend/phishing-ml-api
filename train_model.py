import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from features import extract_url_features

# 0 = Safe, 1 = Phishing
training_data = [
    # Safe URLs (0)
    ("https://github.com/login", 0),
    ("https://www.google.com/search?q=unity", 0),
    ("https://developer.android.com/studio", 0),
    ("https://www.wikipedia.org/wiki/Cybersecurity", 0),
    ("https://www.microsoft.com/en-in", 0),
    ("https://stackoverflow.com/questions", 0),
    ("https://unity.com/releases", 0),
    ("https://www.amazon.in/gp/css/homepage.html", 0),
    ("https://www.linkedin.com/in/profile", 0),
    ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", 0),

    # Phishing URLs (1)
    ("http://paypa1-verify.net/account/login", 1),
    ("http://192.168.1.45/secure-bank-update", 1),
    ("http://free-prize-winner.xyz/claim@user", 1),
    ("http://secure-login-apple-id.tk/confirm", 1),
    ("http://update-your-banking-info.top/signin", 1),
    ("http://amaz0n-security-alert.info/verify", 1),
    ("http://hdfc-kyc-update-alert.buzz/login", 1),
    ("http://sbi-netbanking-verify.ml/auth", 1),
    ("http://netflix-billing-update-account.click/login", 1),
    ("http://103.45.67.89/verify-account-now/signin", 1)
]

X = np.array([extract_url_features(url) for url, _ in training_data])
y = np.array([label for _, label in training_data])

model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X, y)

joblib.dump(model, "phishing_model.pkl")
print("✅ Model trained and saved successfully as phishing_model.pkl!")