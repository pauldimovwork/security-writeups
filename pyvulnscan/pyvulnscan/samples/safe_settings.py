"""EXAMPLE FILE - safe version. A good scanner should report nothing here."""
from flask import Flask

app = Flask(__name__)


@app.route("/")
def home():
    return "Welcome"


if __name__ == "__main__":
    app.run(debug=False)
