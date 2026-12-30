from datetime import datetime
from app import db


class ElectionKey(db.Model):
    """
    Model untuk menyimpan Paillier keypair dan status election.

    Status flow: setup -> open -> closed -> tallied -> announced
    """
    __tablename__ = 'election_keys'

    id = db.Column(db.Integer, primary_key=True)
    public_key = db.Column(db.Text, nullable=True)
    private_key = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), default='setup', nullable=False)
    tally_result = db.Column(db.JSON, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    opened_at = db.Column(db.DateTime, nullable=True)
    closed_at = db.Column(db.DateTime, nullable=True)
    tallied_at = db.Column(db.DateTime, nullable=True)
    announced_at = db.Column(db.DateTime, nullable=True)

    def to_dict(self, include_private=False):
        result = {
            'id': self.id,
            'has_keys': self.public_key is not None,
            'status': self.status,
            'tally_result': self.tally_result,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'opened_at': self.opened_at.isoformat() if self.opened_at else None,
            'closed_at': self.closed_at.isoformat() if self.closed_at else None,
            'tallied_at': self.tallied_at.isoformat() if self.tallied_at else None,
            'announced_at': self.announced_at.isoformat() if self.announced_at else None
        }
        if include_private:
            result['has_private_key'] = self.private_key is not None
        return result
