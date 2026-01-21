from flask import Flask, render_template, redirect, url_for, request
from flask_login import (
    LoginManager, UserMixin,
    login_user, login_required,
    logout_user, current_user
)
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from datetime import datetime

app = Flask(__name__)
app.config['SECRET_KEY'] = 'kunci-rahasia-aman'

bcrypt = Bcrypt(app)
limiter = Limiter(key_func=get_remote_address, default_limits=["100 per hour"])
limiter.init_app(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"

users = {
    "cahyakamila": bcrypt.generate_password_hash("serlita123").decode("utf-8")
}

login_logs = {}

class User(UserMixin):
    def __init__(self, username):
        self.id = username

@login_manager.user_loader
def load_user(user_id):
    if user_id in users:
        return User(user_id)
    return None

@app.route("/", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        if not username or not password:
            return "Input tidak valid"
        if username in users and bcrypt.check_password_hash(users[username], password):
            login_user(User(username))
            login_logs[username] = {
                "time": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
                "ip": request.remote_addr
            }
            return redirect(url_for("dashboard"))
        return "Login gagal"
    return render_template("login.html")

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")

@app.route("/profile")
@login_required
def profile():
    log = login_logs.get(current_user.id, {})
    return render_template("profile.html",
        username=current_user.id,
        login_time=log.get("time", "-"),
        ip_address=log.get("ip", "-")
    )

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True)
