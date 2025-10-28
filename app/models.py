# app/models.py
from app import db, login
from datetime import datetime
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

shares = db.Table('shares',
    db.Column('user_id', db.Integer, db.ForeignKey('user.id'), primary_key=True),
    db.Column('file_id', db.Integer, db.ForeignKey('file.id'), primary_key=True)
)

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), index=True, unique=True)
    password_hash = db.Column(db.String(128))

    files = db.relationship('File', backref='owner', lazy='dynamic')

    shared_files = db.relationship(
        'File', 
        secondary=shares, 
        backref=db.backref('shared_with', lazy='dynamic'), 
        lazy='dynamic'
    )

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f'<User {self.username}>'


@login.user_loader
def load_user(id):
    return User.query.get(int(id))

class File(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    original_filename = db.Column(db.String(256))
    upload_date = db.Column(db.DateTime, index=True, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    
    
    encrypted_filename_aes = db.Column(db.String(256))
    encrypted_filename_des = db.Column(db.String(256))
    encrypted_filename_rc4 = db.Column(db.String(256))
    
    encrypted_report_data_aes = db.Column(db.Text)
    encrypted_report_data_des = db.Column(db.Text)
    encrypted_report_data_rc4 = db.Column(db.Text)
    
    key_aes = db.Column(db.LargeBinary)
    iv_aes = db.Column(db.LargeBinary)
    
    key_des = db.Column(db.LargeBinary)
    iv_des = db.Column(db.LargeBinary)
    
    key_rc4 = db.Column(db.LargeBinary)
    nonce_rc4 = db.Column(db.LargeBinary)

    def __repr__(self):
        return f'<File {self.original_filename}>'


class ActivityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    algorithm = db.Column(db.String(50)) # AES, DES, RC4
    operation = db.Column(db.String(20)) # encrypt, decrypt
    time_taken = db.Column(db.Float)
    ciphertext_size = db.Column(db.Integer, nullable=True) # Opsional untuk dekripsi
    data_size = db.Column(db.Integer)
    timestamp = db.Column(db.DateTime, index=True, default=datetime.utcnow)