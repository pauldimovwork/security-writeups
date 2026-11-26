"""EXAMPLE FILE - intentionally vulnerable. Do not use this code.

Each line marked "# EXPECT:" is a known vulnerability. evaluate.py uses
these markers as the answer key to check whether PyVulnScan finds them.
"""
import sqlite3


def find_user(username):
    connection = sqlite3.connect("app.db")
    cursor = connection.cursor()
    # EXPECT: sql_injection
    cursor.execute("SELECT * FROM users WHERE name = '" + username + "'")
    return cursor.fetchall()


def delete_user(user_id):
    connection = sqlite3.connect("app.db")
    cursor = connection.cursor()
    # EXPECT: sql_injection
    cursor.execute(f"DELETE FROM users WHERE id = {user_id}")
    connection.commit()


def search_products(term):
    connection = sqlite3.connect("app.db")
    cursor = connection.cursor()
    # EXPECT: sql_injection
    cursor.execute("SELECT * FROM products WHERE name LIKE '%{}%'".format(term))
    return cursor.fetchall()


def get_orders(customer):
    connection = sqlite3.connect("app.db")
    cursor = connection.cursor()
    # EXPECT: sql_injection
    cursor.execute("SELECT * FROM orders WHERE customer = '%s'" % customer)
    return cursor.fetchall()
