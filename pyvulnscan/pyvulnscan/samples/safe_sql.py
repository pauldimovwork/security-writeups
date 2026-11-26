"""EXAMPLE FILE - safe version. A good scanner should report nothing here.

Every query uses placeholders (?) and passes the values separately, so user
input can never change the meaning of the SQL.
"""
import sqlite3


def find_user(username):
    connection = sqlite3.connect("app.db")
    cursor = connection.cursor()
    cursor.execute("SELECT * FROM users WHERE name = ?", (username,))
    return cursor.fetchall()


def delete_user(user_id):
    connection = sqlite3.connect("app.db")
    cursor = connection.cursor()
    cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
    connection.commit()


def search_products(term):
    connection = sqlite3.connect("app.db")
    cursor = connection.cursor()
    cursor.execute("SELECT * FROM products WHERE name LIKE ?", ("%" + term + "%",))
    return cursor.fetchall()
