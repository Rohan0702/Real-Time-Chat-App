import os
import re
import sqlite3

from flask import Flask, g, jsonify, render_template, request, session
from flask_socketio import SocketIO, emit, join_room
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "chat_app.db")
USERNAME_PATTERN = re.compile(r"[^a-zA-Z0-9._-]+")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "pulse-chat-dev-secret-change-in-production"
)
socketio = SocketIO(app)

# sid -> username
online_connections = {}


def get_db():
    if "db" not in g:
        connection = sqlite3.connect(DB_PATH)
        connection.row_factory = sqlite3.Row
        g.db = connection
    return g.db


@app.teardown_appcontext
def close_db(_error):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_db():
    connection = sqlite3.connect(DB_PATH)
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                display_name TEXT NOT NULL,
                bio TEXT NOT NULL DEFAULT '',
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.commit()
    finally:
        connection.close()


def normalize_username(raw_username):
    username = (raw_username or "").strip().replace(" ", "_")
    username = USERNAME_PATTERN.sub("", username)
    return username.lower()


def serialize_user(row):
    return {
        "username": row["username"],
        "display_name": row["display_name"],
        "bio": row["bio"] or "",
    }


def get_current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None

    row = get_db().execute(
        "SELECT id, username, display_name, bio, password_hash FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()

    if row is None:
        session.clear()
        return None
    return row


def fetch_user_by_username(username):
    return get_db().execute(
        "SELECT id, username, display_name, bio, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()


def online_user_list():
    usernames = sorted(set(online_connections.values()))
    if not usernames:
        return []

    placeholders = ",".join(["?"] * len(usernames))
    rows = get_db().execute(
        f"SELECT username, display_name, bio FROM users WHERE username IN ({placeholders})",
        usernames,
    ).fetchall()

    by_username = {row["username"]: row for row in rows}
    users = []
    for username in usernames:
        row = by_username.get(username)
        if row is None:
            users.append({"username": username, "display_name": username, "bio": ""})
        else:
            users.append(serialize_user(row))
    return users


def broadcast_online_users():
    socketio.emit("online_users", online_user_list())


def api_error(message, code=400):
    return jsonify({"error": message}), code


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/me", methods=["GET"])
def api_me():
    user = get_current_user()
    if not user:
        return jsonify({"authenticated": False, "user": None})
    return jsonify({"authenticated": True, "user": serialize_user(user)})


@app.route("/api/register", methods=["POST"])
def api_register():
    payload = request.get_json(silent=True) or {}
    username = normalize_username(payload.get("username"))
    display_name = (payload.get("display_name") or "").strip()
    password = payload.get("password") or ""

    if len(username) < 3 or len(username) > 20:
        return api_error("Username must be 3-20 chars using letters, numbers, ., _, -.")
    if len(password) < 6:
        return api_error("Password must be at least 6 characters.")
    if not display_name:
        display_name = username
    if len(display_name) > 30:
        return api_error("Display name must be 30 characters or fewer.")

    password_hash = generate_password_hash(password)
    db = get_db()

    try:
        db.execute(
            "INSERT INTO users (username, password_hash, display_name, bio) VALUES (?, ?, ?, ?)",
            (username, password_hash, display_name, ""),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return api_error("Username already exists.", 409)

    return jsonify({"ok": True, "username": username}), 201


@app.route("/api/login", methods=["POST"])
def api_login():
    payload = request.get_json(silent=True) or {}
    username = normalize_username(payload.get("username"))
    password = payload.get("password") or ""

    if not username or not password:
        return api_error("Username and password are required.")

    user = fetch_user_by_username(username)
    if not user or not check_password_hash(user["password_hash"], password):
        return api_error("Invalid username or password.", 401)

    session["user_id"] = user["id"]
    return jsonify({"ok": True, "user": serialize_user(user)})


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"ok": True})


@app.route("/api/profile", methods=["PUT"])
def api_profile():
    user = get_current_user()
    if not user:
        return api_error("Unauthorized.", 401)

    payload = request.get_json(silent=True) or {}
    display_name = (payload.get("display_name") or "").strip()
    bio = (payload.get("bio") or "").strip()
    current_password = payload.get("current_password") or ""
    new_password = payload.get("new_password") or ""

    if not display_name:
        return api_error("Display name is required.")
    if len(display_name) > 30:
        return api_error("Display name must be 30 characters or fewer.")
    if len(bio) > 180:
        return api_error("Bio must be 180 characters or fewer.")

    password_hash = user["password_hash"]
    if new_password:
        if len(new_password) < 6:
            return api_error("New password must be at least 6 characters.")
        if not current_password:
            return api_error("Current password is required to change password.")
        if not check_password_hash(password_hash, current_password):
            return api_error("Current password is incorrect.")
        password_hash = generate_password_hash(new_password)

    db = get_db()
    db.execute(
        "UPDATE users SET display_name = ?, bio = ?, password_hash = ? WHERE id = ?",
        (display_name, bio, password_hash, user["id"]),
    )
    db.commit()

    updated = db.execute(
        "SELECT id, username, display_name, bio, password_hash FROM users WHERE id = ?",
        (user["id"],),
    ).fetchone()

    broadcast_online_users()
    return jsonify({"ok": True, "user": serialize_user(updated)})


@app.errorhandler(404)
def handle_not_found(_error):
    if request.path.startswith("/api/"):
        return api_error("Not found.", 404)
    return render_template("index.html"), 404


@socketio.on("connect")
def handle_connect():
    user = get_current_user()
    if not user:
        return False
    join_room(user["username"])


@socketio.on("disconnect")
def handle_disconnect():
    if request.sid in online_connections:
        online_connections.pop(request.sid, None)
        broadcast_online_users()


@socketio.on("join")
def handle_join():
    user = get_current_user()
    if not user:
        return

    username = user["username"]
    online_connections[request.sid] = username
    join_room(username)
    broadcast_online_users()


@socketio.on("message")
def handle_message(data):
    user = get_current_user()
    if not user:
        return

    payload = data or {}
    text = (payload.get("text") or "").strip()
    target = (payload.get("to") or "").strip()

    if not text:
        return

    message = {
        "username": user["username"],
        "display_name": user["display_name"],
        "text": text,
    }

    if target:
        recipient = fetch_user_by_username(target)
        if recipient is None:
            return
        message["private"] = True
        message["to"] = target
        emit("message", message, to=target)
        if target != user["username"]:
            emit("message", message, to=user["username"])
        return

    emit("message", message, broadcast=True)


@socketio.on("file")
def handle_file(data):
    user = get_current_user()
    if not user:
        return

    payload = data or {}
    file_blob = payload.get("file")
    name = (payload.get("name") or "file").strip() or "file"
    target = (payload.get("to") or "").strip()

    if not file_blob:
        return

    file_event = {
        "username": user["username"],
        "display_name": user["display_name"],
        "file": file_blob,
        "name": name,
    }

    if target:
        recipient = fetch_user_by_username(target)
        if recipient is None:
            return
        file_event["private"] = True
        file_event["to"] = target
        emit("file", file_event, to=target)
        if target != user["username"]:
            emit("file", file_event, to=user["username"])
        return

    emit("file", file_event, broadcast=True)


@socketio.on("typing")
def handle_typing(data):
    user = get_current_user()
    if not user:
        return

    payload = data or {}
    target = (payload.get("to") or "").strip()
    typing_event = {
        "username": user["username"],
        "display_name": user["display_name"],
    }

    if target:
        recipient = fetch_user_by_username(target)
        if recipient is None:
            return
        typing_event["to"] = target
        emit("typing", typing_event, to=target)
        return

    emit("typing", typing_event, broadcast=True, include_self=False)


if __name__ == "__main__":
    init_db()
    socketio.run(app, debug=True)
