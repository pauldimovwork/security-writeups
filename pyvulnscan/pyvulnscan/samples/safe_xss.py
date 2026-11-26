"""EXAMPLE FILE - safe version. A good scanner should report nothing here.

User input is only ever passed to a template as a variable, or escaped
first, so it is always shown as plain text and never runs as HTML.
"""
from flask import Flask, request, render_template
from jinja2 import Environment
from markupsafe import escape

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return render_template("hello.html", name=name)


@app.route("/comment")
def comment():
    text = request.args.get("text", "")
    return render_template("comment.html", text=escape(text))


template_engine = Environment(autoescape=True)
