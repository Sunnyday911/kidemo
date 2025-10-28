import os
import time
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES, ARC4
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from app import db
from app.models import ActivityLog

def encrypt_aes(data, mode='CBC'):
    key = os.urandom(32)  # AES-256
    if mode == 'CBC':
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(data) + padder.finalize()
        start_time = time.time()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        end_time = time.time()
        encryption_time = end_time - start_time
        ciphertext_size = len(ciphertext)
        data_size = len(data)
        print(f"AES CBC Encryption: Time={encryption_time:.6f}s, Ciphertext Size={ciphertext_size} bytes")
        # Log to database
        log_entry = ActivityLog(
            algorithm=f'AES-{mode}',
            operation='encrypt',
            time_taken=encryption_time,
            ciphertext_size=ciphertext_size,
            data_size=data_size
        )
        db.session.add(log_entry)
        db.session.commit()
        return ciphertext, key, iv
    elif mode == 'CTR':
        nonce = os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CTR(nonce), backend=default_backend())
        encryptor = cipher.encryptor()
        start_time = time.time()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        end_time = time.time()
        encryption_time = end_time - start_time
        ciphertext_size = len(ciphertext)
        data_size = len(data)
        print(f"AES CTR Encryption: Time={encryption_time:.6f}s, Ciphertext Size={ciphertext_size} bytes")
        # Log to database
        log_entry = ActivityLog(
            algorithm=f'AES-{mode}',
            operation='encrypt',
            time_taken=encryption_time,
            ciphertext_size=ciphertext_size,
            data_size=data_size
        )
        db.session.add(log_entry)
        db.session.commit()
        return ciphertext, key, nonce

def decrypt_aes(ciphertext, key, iv_or_nonce, mode='CBC'):
    if mode == 'CBC':
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv_or_nonce), backend=default_backend())
        decryptor = cipher.decryptor()
        start_time = time.time()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        data = unpadder.update(padded_data) + unpadder.finalize()
        end_time = time.time()
        decryption_time = end_time - start_time
        data_size = len(data)
        print(f"AES CBC Decryption: Time={decryption_time:.6f}s")
        # Log to database
        log_entry = ActivityLog(
            algorithm=f'AES-{mode}',
            operation='decrypt',
            time_taken=decryption_time,
            data_size=data_size
        )
        db.session.add(log_entry)
        db.session.commit()
        return data
    elif mode == 'CTR':
        cipher = Cipher(algorithms.AES(key), modes.CTR(iv_or_nonce), backend=default_backend())
        decryptor = cipher.decryptor()
        start_time = time.time()
        data = decryptor.update(ciphertext) + decryptor.finalize()
        end_time = time.time()
        decryption_time = end_time - start_time
        data_size = len(data)
        print(f"AES CTR Decryption: Time={decryption_time:.6f}s")
        # Log to database
        log_entry = ActivityLog(
            algorithm=f'AES-{mode}',
            operation='decrypt',
            time_taken=decryption_time,
            data_size=data_size
        )
        db.session.add(log_entry)
        db.session.commit()
        return data

def encrypt_des(data, mode='CBC'):
    key = os.urandom(8)  # DES key is 8 bytes
    if mode == 'CBC':
        iv = os.urandom(8)
        cipher = Cipher(TripleDES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        padder = padding.PKCS7(64).padder()
        padded_data = padder.update(data) + padder.finalize()
        start_time = time.time()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        end_time = time.time()
        encryption_time = end_time - start_time
        ciphertext_size = len(ciphertext)
        data_size = len(data)
        print(f"DES CBC Encryption: Time={encryption_time:.6f}s, Ciphertext Size={ciphertext_size} bytes")
        # Log to database
        log_entry = ActivityLog(
            algorithm=f'DES-{mode}',
            operation='encrypt',
            time_taken=encryption_time,
            ciphertext_size=ciphertext_size,
            data_size=data_size
        )
        db.session.add(log_entry)
        db.session.commit()
        return ciphertext, key, iv
    elif mode == 'CTR':
        nonce = os.urandom(8)
        cipher = Cipher(TripleDES(key), modes.CTR(nonce), backend=default_backend())
        encryptor = cipher.encryptor()
        start_time = time.time()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        end_time = time.time()
        encryption_time = end_time - start_time
        ciphertext_size = len(ciphertext)
        data_size = len(data)
        print(f"DES CTR Encryption: Time={encryption_time:.6f}s, Ciphertext Size={ciphertext_size} bytes")
        # Log to database
        log_entry = ActivityLog(
            algorithm=f'DES-{mode}',
            operation='encrypt',
            time_taken=encryption_time,
            ciphertext_size=ciphertext_size,
            data_size=data_size
        )
        db.session.add(log_entry)
        db.session.commit()
        return ciphertext, key, nonce

def decrypt_des(ciphertext, key, iv_or_nonce, mode='CBC'):
    if mode == 'CBC':
        cipher = Cipher(TripleDES(key), modes.CBC(iv_or_nonce), backend=default_backend())
        decryptor = cipher.decryptor()
        start_time = time.time()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(64).unpadder()
        data = unpadder.update(padded_data) + unpadder.finalize()
        end_time = time.time()
        decryption_time = end_time - start_time
        data_size = len(data)
        print(f"DES CBC Decryption: Time={decryption_time:.6f}s")
        # Log to database
        log_entry = ActivityLog(
            algorithm=f'DES-{mode}',
            operation='decrypt',
            time_taken=decryption_time,
            data_size=data_size
        )
        db.session.add(log_entry)
        db.session.commit()
        return data
    elif mode == 'CTR':
        cipher = Cipher(TripleDES(key), modes.CTR(iv_or_nonce), backend=default_backend())
        decryptor = cipher.decryptor()
        start_time = time.time()
        data = decryptor.update(ciphertext) + decryptor.finalize()
        end_time = time.time()
        decryption_time = end_time - start_time
        data_size = len(data)
        print(f"DES CTR Decryption: Time={decryption_time:.6f}s")
        # Log to database
        log_entry = ActivityLog(
            algorithm=f'DES-{mode}',
            operation='decrypt',
            time_taken=decryption_time,
            data_size=data_size
        )
        db.session.add(log_entry)
        db.session.commit()
        return data

def encrypt_rc4(data):
    key = os.urandom(16)  # RC4 key
    nonce = os.urandom(16)  # Using nonce for RC4
    # RC4 is a stream cipher, using key + nonce
    cipher = Cipher(ARC4(key + nonce), mode=None, backend=default_backend())
    encryptor = cipher.encryptor()
    start_time = time.time()
    ciphertext = encryptor.update(data) + encryptor.finalize()
    end_time = time.time()
    encryption_time = end_time - start_time
    ciphertext_size = len(ciphertext)
    data_size = len(data)
    print(f"RC4 Encryption: Time={encryption_time:.6f}s, Ciphertext Size={ciphertext_size} bytes")
    # Log to database
    log_entry = ActivityLog(
        algorithm='RC4',
        operation='encrypt',
        time_taken=encryption_time,
        ciphertext_size=ciphertext_size,
        data_size=data_size
    )
    db.session.add(log_entry)
    db.session.commit()
    return ciphertext, key, nonce

def decrypt_rc4(ciphertext, key, nonce):
    cipher = Cipher(ARC4(key + nonce), mode=None, backend=default_backend())
    decryptor = cipher.decryptor()
    start_time = time.time()
    data = decryptor.update(ciphertext) + decryptor.finalize()
    end_time = time.time()
    decryption_time = end_time - start_time
    data_size = len(data)
    print(f"RC4 Decryption: Time={decryption_time:.6f}s")
    # Log to database
    log_entry = ActivityLog(
        algorithm='RC4',
        operation='decrypt',
        time_taken=decryption_time,
        data_size=data_size
    )
    db.session.add(log_entry)
    db.session.commit()
    return data

def encrypt_with_key_and_iv(data, key, iv_or_nonce, algorithm, is_nonce=False):
    mode = modes.CTR if is_nonce else modes.CBC
    
    if algorithm == 'AES':
        CipherAlgo = algorithms.AES
        block_size = 128
    elif algorithm == 'DES':
        CipherAlgo = TripleDES
        block_size = 64
    elif algorithm == 'RC4':
        # RC4 tidak menggunakan mode/padding, ini adalah kasus khusus
        cipher = Cipher(ARC4(key + iv_or_nonce), mode=None, backend=default_backend())
        encryptor = cipher.encryptor()
        return encryptor.update(data) + encryptor.finalize()
    else:
        raise ValueError("Unsupported algorithm in helper function")

    # Logika untuk CBC/CTR (AES dan DES)
    cipher = Cipher(CipherAlgo(key), mode(iv_or_nonce), backend=default_backend())
    encryptor = cipher.encryptor()
    
    if mode == modes.CBC:
        padder = padding.PKCS7(block_size).padder()
        padded_data = padder.update(data) + padder.finalize()
        return encryptor.update(padded_data) + encryptor.finalize()
    else: # CTR
        return encryptor.update(data) + encryptor.finalize()
    
def encrypt_aes_ctr(data):
    return encrypt_aes(data, mode='CTR')

def decrypt_aes_ctr(ciphertext, key, nonce):
    return decrypt_aes(ciphertext, key, nonce, mode='CTR')

def encrypt_des_ctr(data):
    return encrypt_des(data, mode='CTR')

def decrypt_des_ctr(ciphertext, key, nonce):
    return decrypt_des(ciphertext, key, nonce, mode='CTR')