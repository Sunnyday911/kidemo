# app/routes.py
import os
import io
import uuid
import time
import json
from sqlalchemy import func
from flask import render_template, Blueprint, flash, redirect, url_for, current_app, request, abort, send_file, json
from app.forms import LoginForm, UploadForm, RegistrationForm, ShareForm
from flask_login import login_required, current_user, current_user, login_user, logout_user
from app.models import User,File, ActivityLog
from app import db
from app.encryption_utils import encrypt_aes, encrypt_des, encrypt_rc4, decrypt_aes, decrypt_des, decrypt_rc4
from app.encryption_utils import encrypt_with_key_and_iv 

bp = Blueprint('main', __name__)

@bp.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()

    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user is None or not user.check_password(form.password.data):

            flash('invalid username or password', 'danger')
            return redirect(url_for('main.login'))
        
        login_user(user)
        flash('login successful!', 'success')

        return redirect(url_for('main.dashboard'))
    return render_template('auth/login.html', title='Sign In', form=form)


@bp.route('/')
def index():
    return "<h1>Ini Halaman Utama</h1><p>Coba buka <a href='/login'>halaman login</a>.</p>"


@bp.route('/register', methods=['GET', 'POST'])
def register():
   
    
    form = RegistrationForm()
    
    
    if form.validate_on_submit():
       
        user = User(username=form.username.data)
        
        
        user.set_password(form.password.data)
        
        
        db.session.add(user)
        db.session.commit()
        
        
        flash('Congratulations, you are now a registered user!')
        return redirect(url_for('main.login'))
        
   
    return render_template('auth/register.html', title='Register', form=form)



@bp.route('/dashboard')
@login_required 
def dashboard():
    
    my_files = current_user.files.all()
    
    
    shared_files = current_user.shared_files.all()
    share_form = ShareForm() 
    
    return render_template('main/dashboard.html', 
                           title='Dashboard', 
                           my_files=my_files, 
                           shared_files=shared_files,
                           share_form=share_form)
    
    
    return render_template('main/dashboard.html', 
                           title='Dashboard', 
                           my_files=my_files, 
                           shared_files=shared_files)

@bp.route('/logout')
def logout():
    
    return redirect(url_for('main.login'))

@bp.route('/upload', methods=['GET', 'POST'])
@login_required
def upload():
    form = UploadForm()
    if form.validate_on_submit():
        file_obj = form.file.data
        original_filename = file_obj.filename
        file_data = file_obj.read()
        
        unique_id = str(uuid.uuid4())
        
        # --- LANGKAH 1: ENKRIPSI FILE DAN DAPATKAN KUNCI (DIBIARKAN) ---
        ciphertext_aes, key_aes, iv_aes = encrypt_aes(file_data)
        aes_filename = f"{unique_id}_aes.enc"
        
        ciphertext_des, key_des, iv_des = encrypt_des(file_data)
        des_filename = f"{unique_id}_des.enc"
        
        ciphertext_rc4, key_rc4, nonce_rc4 = encrypt_rc4(file_data)
        rc4_filename = f"{unique_id}_rc4.enc"

        # --- LANGKAH 2: SIMULASI DATA LAPORAN ---
        report_data = {
            "project": original_filename,
            "budget": 500000,
            "status": "Completed",
            "audit_result": "Simulated Report Data"
        }
        report_data_json = json.dumps(report_data).encode('utf-8')

        # Inisialisasi variabel laporan
        encrypted_report_aes = ''
        encrypted_report_des = ''
        encrypted_report_rc4 = ''

        # --- LANGKAH 3: ENKRIPSI DATA LAPORAN DENGAN KUNCI YANG SUDAH ADA ---
        try:
            # Enkripsi AES (menggunakan key_aes dan iv_aes)
            ciphertext_report_aes = encrypt_with_key_and_iv(report_data_json, key_aes, iv_aes, 'AES')
            encrypted_report_aes = ciphertext_report_aes.hex()
            
            # Enkripsi DES (menggunakan key_des dan iv_des)
            ciphertext_report_des = encrypt_with_key_and_iv(report_data_json, key_des, iv_des, 'DES')
            encrypted_report_des = ciphertext_report_des.hex()
            
            # Enkripsi RC4 (menggunakan key_rc4 dan nonce_rc4)
            ciphertext_report_rc4 = encrypt_with_key_and_iv(report_data_json, key_rc4, nonce_rc4, 'RC4', is_nonce=True)
            encrypted_report_rc4 = ciphertext_report_rc4.hex()

        except Exception as e:
            # JIKA TERJADI CRASH, CETAK PESAN INI KE TERMINAL (Untuk debugging)
            print(f"\n[ERROR KRIPTOGRAFI LAPORAN]: Enkripsi laporan gagal. {e}")
            flash(f"Warning: Enkripsi data laporan gagal ({e}). File tetap terunggah.", "danger")
            # Karena crash, kita lanjutkan dengan variabel kosong

        # --- LANGKAH 4: Simpan File dan Data ---
        upload_path = current_app.config['UPLOAD_FOLDER'] 
        with open(os.path.join(upload_path, aes_filename), 'wb') as f:
            f.write(ciphertext_aes)
        with open(os.path.join(upload_path, des_filename), 'wb') as f:
            f.write(ciphertext_des)
        with open(os.path.join(upload_path, rc4_filename), 'wb') as f:
            f.write(ciphertext_rc4)
            
        # --- 5. Simpan informasi file (dan KUNCI!) ke database ---
        new_file = File(
            original_filename=original_filename,
            user_id=current_user.id,
            encrypted_filename_aes=aes_filename,
            encrypted_filename_des=des_filename,
            encrypted_filename_rc4=rc4_filename,
            key_aes=key_aes,
            iv_aes=iv_aes,
            key_des=key_des,
            iv_des=iv_des,
            key_rc4=key_rc4,
            nonce_rc4=nonce_rc4,
            
            # --- SIMPAN DATA LAPORAN TERENKRIPSI ---
            encrypted_report_data_aes=encrypted_report_aes, # Variabel ini sekarang ada nilai kosong jika crash
            encrypted_report_data_des=encrypted_report_des,
            encrypted_report_data_rc4=encrypted_report_rc4,
        )
        db.session.add(new_file)
        db.session.commit()

        flash('File and 3-version Report data uploaded and encrypted successfully!', 'success')
        return redirect(url_for('main.dashboard'))
    
    return render_template('main/upload.html', title='Upload File', form=form)

@bp.route('/share/<int:file_id>', methods=['POST'])
@login_required
def share(file_id):
    
    file_to_share = File.query.get_or_404(file_id)

   
    if file_to_share.owner != current_user:
        flash('You can only share your own files.', 'danger')
        abort(403) 


    recipient_username = request.form.get('username')
    if not recipient_username:
        flash('Recipient username cannot be empty.', 'danger')
        return redirect(url_for('main.dashboard'))

    
    recipient = User.query.filter_by(username=recipient_username).first()

    
    if recipient is None:
        flash(f'User "{recipient_username}" not found.', 'danger')
    elif recipient == current_user:
        flash('You cannot share a file with yourself.', 'danger')
    elif file_to_share in recipient.shared_files:
        flash(f'File already shared with "{recipient_username}".', 'info')
    else:
        
        recipient.shared_files.append(file_to_share)
        db.session.commit()
        flash(f'File successfully shared with "{recipient_username}".', 'success')
    
    
    return redirect(url_for('main.dashboard'))


@bp.route('/download/<int:file_id>/<string:algo>')
@login_required
def download(file_id, algo):
    
    file_record = File.query.get_or_404(file_id)

    
    if file_record.owner != current_user and file_record not in current_user.shared_files:
        abort(403) 

    
    if algo == 'aes':
        encrypted_filename = file_record.encrypted_filename_aes
        key = file_record.key_aes
        iv = file_record.iv_aes
        decrypt_function = decrypt_aes
    elif algo == 'des':
        encrypted_filename = file_record.encrypted_filename_des
        key = file_record.key_des
        iv = file_record.iv_des
        decrypt_function = decrypt_des
    elif algo == 'rc4':
        encrypted_filename = file_record.encrypted_filename_rc4
        key = file_record.key_rc4
        nonce = file_record.nonce_rc4
        decrypt_function = decrypt_rc4
    else:
        abort(404) 

   
    file_path = os.path.join(current_app.config['UPLOAD_FOLDER'], encrypted_filename)
    with open(file_path, 'rb') as f:
        encrypted_data = f.read()

    
    start_time = time.time()
    if algo in ['aes', 'des']:
        decrypted_data = decrypt_function(encrypted_data, key, iv)
    else: 
        decrypted_data = decrypt_function(encrypted_data, key, nonce)
    decryption_time = time.time() - start_time

   
    log_entry = ActivityLog(
        algorithm=f'{algo.upper()}',
        operation='decrypt',
        time_taken=decryption_time,
        data_size=len(decrypted_data)
       
    )
    db.session.add(log_entry)
    db.session.commit()
    
  
    return send_file(
        io.BytesIO(decrypted_data),
        mimetype='application/octet-stream', 
        as_attachment=True, 
        download_name=file_record.original_filename
    )

@bp.route('/report/<int:file_id>', methods=['GET'])
@login_required
def view_report(file_id):
    file_record = File.query.get_or_404(file_id)
    
    # 1. Validasi Akses: Hanya pemilik atau yang di-share yang bisa melihat
    if file_record.owner != current_user and file_record not in current_user.shared_files:
        abort(403) # Forbidden
        
    # Tentukan algoritma yang akan didekripsi (default ke AES)
    # Ini bisa kamu ambil dari parameter URL jika ingin membuat tombol pilihan di dashboard
    algo_to_view = request.args.get('algo', 'aes') 
    
    # Inisialisasi variabel
    encrypted_data_hex = None
    key = None
    iv_or_nonce = None
    decrypt_func = None
    
    # 2. Memilih Versi Enkripsi (Menetapkan Alat Dekripsi)
    if algo_to_view == 'aes':
        encrypted_data_hex = file_record.encrypted_report_data_aes
        key = file_record.key_aes
        iv_or_nonce = file_record.iv_aes
        decrypt_func = decrypt_aes
    elif algo_to_view == 'des':
        encrypted_data_hex = file_record.encrypted_report_data_des
        key = file_record.key_des
        iv_or_nonce = file_record.iv_des
        decrypt_func = decrypt_des
    elif algo_to_view == 'rc4':
        encrypted_data_hex = file_record.encrypted_report_data_rc4
        key = file_record.key_rc4
        iv_or_nonce = file_record.nonce_rc4 # RC4 menggunakan nonce
        decrypt_func = decrypt_rc4
    else:
        flash("Invalid decryption algorithm selected.", "danger")
        return redirect(url_for('main.dashboard'))

    # Cek apakah data untuk algoritma ini ada
    if not encrypted_data_hex:
        flash(f'No encrypted report data found for {algo_to_view.upper()} in the database.', 'info')
        return redirect(url_for('main.dashboard'))
        
    # 3. Dekripsi Data
    try:
        # Konversi hex string kembali ke bytes
        encrypted_data_bytes = bytes.fromhex(encrypted_data_hex)
        
        # Panggil fungsi dekripsi
        decrypted_report_bytes = decrypt_func(encrypted_data_bytes, key, iv_or_nonce)
        
        # 4. Konversi Ulang ke JSON/Python Object
        report_data_json = decrypted_report_bytes.decode('utf-8')
        report_data = json.loads(report_data_json)
        
    except Exception as e:
        flash(f'Decryption failed using {algo_to_view.upper()}: {e}', 'danger')
        report_data = {"Error": "Failed to decrypt report data."}
        
    # 5. Tampilkan Hasil
    return render_template('main/report_view.html', 
                           title=f"Report: {file_record.original_filename}", 
                           filename=file_record.original_filename,
                           algo=algo_to_view.upper(),
                           report=report_data,
                           file_record=file_record)
@bp.route('/performance')
@login_required # Hanya user terdaftar yang bisa melihat
def performance():
    # 1. Hitung rata-rata kinerja dari semua log di database
    performance_results = db.session.query(
        ActivityLog.algorithm,
        ActivityLog.operation,
        func.avg(ActivityLog.time_taken).label('avg_time'),
        func.avg(ActivityLog.ciphertext_size).label('avg_size')
    ).group_by(ActivityLog.algorithm, ActivityLog.operation).all()

    # 2. Format hasil ke dalam struktur yang mudah diakses di template
    results_map = {}
    
    for algo, operation, avg_time, avg_size in performance_results:
        if algo not in results_map:
            results_map[algo] = {}
        
        # Simpan data ke dalam kamus (misalnya: results_map['AES']['encrypt_time'])
        results_map[algo][f'{operation}_time'] = avg_time
        if avg_size is not None:
             results_map[algo][f'{operation}_size'] = avg_size

    # 3. Kirim data yang sudah diolah ke template
    return render_template('main/performance.html', 
                           title='Performance Comparison', 
                           results=results_map)

