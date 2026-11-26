"""Tiny demo API. Uses Flask and requests. PyYAML, Pillow and cryptography are installed but never imported."""
import json
import requests
from flask import Flask, jsonify

app = Flask(__name__)


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/parse")
def parse():
    # requests is used only to build and parse a URL, so no outbound call is made
    req = requests.Request("GET", "http://example.invalid/items", params={"q": "demo"}).prepare()
    return jsonify(url=req.url, body=json.loads('{"items": [1, 2, 3]}'))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
