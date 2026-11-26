"""EXAMPLE FILE - intentionally vulnerable. Do not use this code.

This is a tiny web app. PyVulnScan only READS this file, so Flask does not
need to be installed. Each "# EXPECT:" line marks a known vulnerability.
"""
from flask import Flask, request, render_template_string
from jinja2 import Environment
from markupsafe import Markup

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # EXPECT: xss
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/comment")
def comment():
    text = request.args.get("text", "")
    # EXPECT: xss
    return Markup("<p>" + text + "</p>")


@app.route("/search")
def search():
    term = request.args.get("q", "")
    # EXPECT: xss
    return "<p>You searched for: %s</p>" % term


# EXPECT: xss
template_engine = Environment(autoescape=False)
