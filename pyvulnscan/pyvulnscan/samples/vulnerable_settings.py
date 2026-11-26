"""EXAMPLE FILE - intentionally vulnerable. Do not use this code.

Each "# EXPECT:" line marks a known vulnerability.
"""
from flask import Flask

app = Flask(__name__)


@app.route("/")
def home():
    return "Welcome"


if __name__ == "__main__":
    # EXPECT: insecure_settings
    app.run(debug=True)
