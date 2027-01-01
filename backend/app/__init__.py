"""
Flask Application Factory untuk E-Voting PoC dengan Paillier Homomorphic Encryption.

Aplikasi ini adalah Proof of Concept untuk simulasi Pemilihan Umum Raya (Pemira)
tingkat fakultas, sebagai bagian dari penelitian skripsi tentang penerapan
Paillier Homomorphic Encryption pada sistem e-voting.
"""

import os
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_cors import CORS

from .config import config

# Initialize extensions
db = SQLAlchemy()
migrate = Migrate()


def create_app(config_name=None):
    """
    Application factory function.

    Args:
        config_name: Configuration name ('development', 'production', or 'default')

    Returns:
        Flask application instance
    """
    if config_name is None:
        config_name = os.environ.get('FLASK_ENV', 'default')

    app = Flask(__name__)
    app.config.from_object(config[config_name])

    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db)

    # CORS - allow frontend origins with credentials (http + https)
    CORS(app,
         supports_credentials=True,
         origins=[
             'http://localhost:4321',
             'http://127.0.0.1:4321',
             'http://paillier-vote.nakiasuryanto.com',
             'https://paillier-vote.nakiasuryanto.com',
             'http://paillier-vote-frontend.nakiasuryanto.com',
             'https://paillier-vote-frontend.nakiasuryanto.com',
             'http://paillier.vote',
             'https://paillier.vote',
         ])

    # Register blueprints
    from .routes import auth, voter, admin
    app.register_blueprint(auth.bp, url_prefix='/api/auth')
    app.register_blueprint(voter.bp, url_prefix='/api/voter')
    app.register_blueprint(admin.bp, url_prefix='/api/admin')

    # Health check endpoint
    @app.route('/api/health')
    def health_check():
        return {'status': 'healthy', 'message': 'E-Voting PoC API is running'}

    return app
