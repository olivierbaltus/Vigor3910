"""Mount the local Vigor dashboard beside the Pi journal."""

import hmac
import http.client
import ipaddress
import re
from secrets import token_urlsafe
from urllib.parse import quote, quote_from_bytes

from flask import Flask, Response, abort, jsonify, redirect, render_template_string, request, session, url_for
from werkzeug.wsgi import get_input_stream


UPSTREAM_HOST = "127.0.0.1"
UPSTREAM_PORT = 8766
UPSTREAM_AUTHORITY = f"{UPSTREAM_HOST}:{UPSTREAM_PORT}"
MAX_BODY = 10 * 1024 * 1024
METHODS = ("GET", "HEAD", "POST")
RESPONSE_HEADERS = {
    "content-length", "content-type", "content-security-policy",
    "referrer-policy", "x-content-type-options",
}
LOGIN_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign in · Vigor 3910</title>
  <link rel="stylesheet" href="/journal/static/journal.css">
</head>
<body>
  <main class="shell">
    <section class="panel login-panel">
      <h1>Sign in to Vigor 3910</h1>
      <p class="muted">Use your Pi journal credentials.</p>
      {% if invalid %}<p class="warnings" role="alert">Incorrect username or password.</p>{% endif %}
      <form class="login-form" method="post">
        <input type="hidden" name="token" value="{{ token }}">
        <label>Username <input name="username" autocomplete="username" required autofocus></label>
        <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
        <button class="button" type="submit">Sign in</button>
      </form>
    </section>
  </main>
</body>
</html>"""


def _is_loopback(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    return (mapped or ip).is_loopback


def _with_query(path):
    query = quote_from_bytes(request.query_string, safe="!$&'()*+,-./:;=?@%")
    return f"{path}?{query}" if query else path


def create_vigor_proxy(host, web_user, web_password):
    app = Flask(__name__, static_folder=None)
    trusted_hosts = ["localhost", "127.0.0.1", "[::1]", host]
    app.secret_key = token_urlsafe(32)
    app.config.update(
        TRUSTED_HOSTS=trusted_hosts, MAX_CONTENT_LENGTH=MAX_BODY,
        SESSION_COOKIE_NAME="vigor_pi", SESSION_COOKIE_PATH="/vigor", SESSION_COOKIE_SAMESITE="Lax",
    )
    host_pattern = re.compile(
        rf"(?:{'|'.join(map(re.escape, trusted_hosts))})(?::[0-9]+)?", re.IGNORECASE,
    )
    username = (web_user or "").encode("utf-8")
    password = (web_password or "").encode("utf-8")

    def valid_login(user, secret):
        return (username and password
                and hmac.compare_digest((user or "").encode("utf-8"), username)
                and hmac.compare_digest((secret or "").encode("utf-8"), password))

    @app.before_request
    def authorize():
        # Also check the complete IPv6 host on Werkzeug versions that split at the first colon.
        if not host_pattern.fullmatch(request.host):
            abort(400)
        if request.endpoint == "login" or _is_loopback(request.remote_addr) or session.get("authenticated"):
            return None
        if not (username or password):
            return None
        auth = request.authorization
        if auth and auth.type == "basic" and valid_login(auth.username, auth.password):
            return None
        if request.method in ("GET", "HEAD") and (request.path == "/" or
                                                 request.headers.get("Sec-Fetch-Mode") == "navigate"):
            return redirect(url_for("login"), code=303)
        return jsonify(error="Vigor authentication required."), 401

    # Accept bookmarks from earlier releases.
    @app.route("/connexion", methods=("GET", "POST"))
    @app.route("/login", methods=("GET", "POST"))
    def login():
        invalid = False
        if request.method == "POST":
            request.max_content_length = 4096
            token = session.get("login_token", "")
            supplied = request.form.get("token", "")
            if not token or not hmac.compare_digest(token.encode(), supplied.encode()):
                abort(400)
            if valid_login(request.form.get("username"), request.form.get("password")):
                session.clear()
                session["authenticated"] = True
                return redirect(f"{request.script_root}/", code=303)
            invalid = True
        token = session.setdefault("login_token", token_urlsafe(24))
        return Response(render_template_string(LOGIN_PAGE, token=token, invalid=invalid),
                        401 if invalid else 200, mimetype="text/html", headers={
                            "Content-Security-Policy": "default-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
                        })

    @app.before_request
    def redirect_bare_mount():
        if request.method in METHODS and request.environ.get("PATH_INFO") == "":
            return redirect(_with_query(f"{request.script_root}/"), code=308)

    @app.after_request
    def disable_cache(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.route("/", defaults={"path": ""}, methods=METHODS, provide_automatic_options=False)
    @app.route("/<path:path>", methods=METHODS, provide_automatic_options=False)
    def proxy(path):
        headers = {"Host": UPSTREAM_AUTHORITY}
        origin = request.headers.get("Origin")
        same_origin = origin == f"{request.scheme}://{request.host}"
        fetch_site = request.headers.get("Sec-Fetch-Site")
        if fetch_site is not None:
            headers["Sec-Fetch-Site"] = fetch_site
        if same_origin:
            headers["Origin"] = f"http://{UPSTREAM_AUTHORITY}"

        body = None
        if request.method == "POST":
            if (origin and not same_origin) or fetch_site == "cross-site":
                abort(403)
            if (request.content_length or 0) > MAX_BODY:
                abort(413)
            body = get_input_stream(request.environ).read(MAX_BODY + 1)
            if len(body) > MAX_BODY:
                abort(413)
            if request.content_type is not None:
                headers["Content-Type"] = request.content_type

        connection = http.client.HTTPConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=15)
        method = "GET" if request.method == "HEAD" else request.method
        try:
            connection.request(method, _with_query(f"/{quote(path, safe='/')}"), body, headers)
            upstream = connection.getresponse()
        except (OSError, http.client.HTTPException):
            connection.close()
            return Response("The Vigor dashboard is unavailable.", 502)

        result_headers = [(key, value) for key, value in upstream.getheaders()
                          if key.lower() in RESPONSE_HEADERS]
        result_body = b"" if request.method == "HEAD" else iter(lambda: upstream.read(65536), b"")
        response = Response(result_body, upstream.status, headers=result_headers)
        if request.method == "HEAD":
            response.automatically_set_content_length = False
        response.call_on_close(upstream.close)
        response.call_on_close(connection.close)
        return response

    return app
