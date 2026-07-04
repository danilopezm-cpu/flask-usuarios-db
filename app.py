#!/usr/bin/env python3

import sqlite3
import os
from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'devasc_examen_2026_secreto_seguro'  # Cambia esto en producción
DB_NAME = 'usuarios.db'

def init_db():
    """Crea la tabla de usuarios si no existe."""
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()
    print("✅ Base de datos inicializada.")

def add_user(username, password):
    """Agrega usuario con contraseña hasheada."""
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    pw_hash = generate_password_hash(password, method='pbkdf2:sha256', salt_length=16)
    try:
        c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", 
                  (username, pw_hash))
        conn.commit()
        print(f"✅ Usuario '{username}' agregado con hash.")
    except sqlite3.IntegrityError:
        print(f"ℹ️  Usuario '{username}' ya existe (no se duplicó).")
    conn.close()

# ==================== RUTAS DEL SITIO WEB ====================

@app.route('/')
def login_page():
    """Página de login."""
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    """Valida usuario y contraseña (usando hash)."""
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')

    if not username or not password:
        flash('Por favor completa todos los campos.', 'error')
        return redirect(url_for('login_page'))

    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
    row = c.fetchone()
    conn.close()

    if row and check_password_hash(row[0], password):
        session['username'] = username
        flash(f'¡Bienvenido/a, {username}! Login exitoso.', 'success')
        return redirect(url_for('dashboard'))
    else:
        flash('Usuario o contraseña incorrectos.', 'error')
        return redirect(url_for('login_page'))

@app.route('/dashboard')
def dashboard():
    """Página protegida después del login."""
    if 'username' not in session:
        flash('Debes iniciar sesión primero.', 'error')
        return redirect(url_for('login_page'))
    
    return render_template('dashboard.html', username=session['username'])

@app.route('/logout')
def logout():
    """Cierra sesión."""
    session.pop('username', None)
    flash('Sesión cerrada correctamente.', 'info')
    return redirect(url_for('login_page'))

# ==================== MAIN ====================

if __name__ == '__main__':
    print("=" * 60)
    print("🚀 INICIANDO APLICACIÓN DEVASC - SISTEMA DE USUARIOS")
    print("=" * 60)
    
    init_db()
    
    
    print("\n📥 Agregando usuarios de ejemplo (edita estos nombres y contraseñas):")
    add_user("Daniel.lopez", "ExamenDevasc2026!")     
    add_user("VicentePangue", "ClaveSegura456")        
    add_user("DiegoBravo", "Password789")         
    add_user("LuisGuzman", "Password123")  
   
    print("\n🌐 Iniciando servidor web en http://0.0.0.0:5800")
    print("   Accede desde el navegador de la VM o configura port forwarding.")
    print("=" * 60)
    
    app.run(host='0.0.0.0', port=5800, debug=True)
