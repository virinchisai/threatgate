"""Deliberately vulnerable code to smoke-test the threatgate PR check. Do not merge."""

import requests
from flask import Flask, request

app = Flask(__name__)


@app.post("/webhooks/preview")
def preview():
    url = request.json["url"]
    resp = requests.get(url, timeout=5, verify=False)
    return {"status": resp.status_code, "body": resp.text[:2000]}
