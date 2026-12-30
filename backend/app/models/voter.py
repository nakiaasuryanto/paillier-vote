from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from app import db


class Voter(db.Model):
    """Model untuk data pemilih."""
    __tablename__ = 'voters'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    has_voted = db.Column(db.Boolean, default=False, nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __init__(self, username, password, is_admin=False, **kwargs):
        super().__init__(**kwargs)
        self.username = username
        self.is_admin = is_admin
        self.set_password(password)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'has_voted': self.has_voted,
            'is_admin': self.is_admin,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
