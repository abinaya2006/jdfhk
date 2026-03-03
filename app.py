from flask import Flask,render_template,request,flash,redirect,url_for,session
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
import os

app=Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///userauth.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = os.urandom(24)

db=SQLAlchemy(app)
bcrypt=Bcrypt(app)

class User(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    name=db.Column(db.String(10),nullable=False,unique=True)
    passw=db.Column(db.String(255),nullable=False)

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method == 'POST':
        
        usn = request.form.get('username')
        pas = request.form.get('passw')
        exist=User.query.filter_by(name=usn).first()

        if exist and bcrypt.check_password_hash(exist.passw,pas):
            session['user_id']=exist.id
            session['username'] = exist.name
            flash('login successful','success')
            return redirect (url_for('register'))
        flash('Invalid username or password','error')
        return render_template('login.html')



    return render_template('login.html')

@app.route('/register',methods=['GET','POST'])
def register():
    if request.method == 'POST':
        
        usn = request.form.get('username')
        pas = request.form.get('passw')
        
        hashed_pass=bcrypt.generate_password_hash(pas).decode('utf-8')

        exist=User.query.filter_by(name=usn).all()
        if exist:
            flash('User already exist. Try loging in','error')
            return render_template('register.html')
        
        if(len(usn))>10:
            flash('Username must be 10 characters or less','error')
            return render_template('register.html')


        new=User(name=usn,passw=hashed_pass)
        db.session.add(new)
        db.session.commit()

        flash("user successfully created",'success')
        return redirect(url_for('login'))

    
    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out!','info')
    return redirect(url_for('login'))

if __name__=="__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)

