# app/__init__.py
from flask import Flask
from config import Config
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_login import LoginManager

# Inisialisasi ekstensi
db = SQLAlchemy()
migrate = Migrate()
login = LoginManager()
# Jika user mencoba mengakses halaman yang butuh login, arahkan ke halaman 'login'
login.login_view = 'main.login'

def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Hubungkan ekstensi dengan aplikasi Flask
    db.init_app(app)
    migrate.init_app(app, db)
    login.init_app(app)

    # Daftarkan blueprint yang berisi rute-rute aplikasi
    from app.routes import bp as main_bp
    app.register_blueprint(main_bp)

    return app

# Import model agar bisa dikenali oleh Flask-Migrate
from app import models