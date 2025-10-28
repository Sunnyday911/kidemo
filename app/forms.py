# app/forms.py
from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired
from wtforms import StringField, PasswordField, SubmitField 
from wtforms.validators import DataRequired, EqualTo, ValidationError
from app.models import User



class LoginForm(FlaskForm):
    
    username = StringField('Username', validators=[DataRequired()])
    
    # Field untuk password, wajib diisi
    password = PasswordField('Password', validators=[DataRequired()])
    
    
    submit = SubmitField('Sign In')

    

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])

    password = PasswordField('Password', validators=[DataRequired()])

    password2 = PasswordField('Repeat Password', validators=[DataRequired(), EqualTo('password', message='Password Must Match')])

    register = SubmitField('Create Account')

    def validate_username(self, username):
        user = User.query.filter_by(username=username.data).first()
        if user is not None:
            # Jika user ditemukan, tampilkan error
            raise ValidationError('Please use a different username.')
        
class UploadForm(FlaskForm):
    file = FileField('Select a File', validators=[FileRequired()])
    submit = SubmitField('Upload and Encrypt')

class ShareForm(FlaskForm):
    pass