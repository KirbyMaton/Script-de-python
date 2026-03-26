import os
from threading import settrace_all_threads
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature
import hashlib

#------Comentar para pruebas :P
#Genera el archivo
with open("practica.txt", "w") as f:
    f.write("Contenido super mega confidencial (creeme)")
#-------

#Calcula el hash del archivo
def calcularHash(practica):
    sha256_hash=hashlib.sha256()

    with open (practica, "rb") as f:
        for bloque in iter(lambda: f.read(4096), b""):
            sha256_hash.update(bloque)
    return sha256_hash.hexdigest()

#Se crea la llave para el cifrado
def llave(password: str, salt: bytes):
    kdf=PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    return kdf.derive(password.encode())

#Se cifra el archivo
def cifrar(archivo_origen, password):
    salt=os.urandom(16)
    nonce=os.urandom(12)
    key=llave(password, salt)
    aesgcm=AESGCM(key)

    with open(archivo_origen, "rb") as f:
        datos=f.read()

    cifrado=aesgcm.encrypt(nonce, datos, None)

    with open(archivo_origen + ".enc", "wb") as f:
        f.write(salt + nonce + cifrado)

def descifrar(archivo_cifrado, password):
    with open(archivo_cifrado, "rb") as f:
        contenido=f.read()

    salt, nonce, cifrado = contenido[:16], contenido[16:28], contenido[28:]

    key=llave(password, salt)
    aesgcm=AESGCM(key)

    try:
        originales=aesgcm.decrypt(nonce, cifrado, None)
        with open(archivo_cifrado.replace(".enc", ""), "wb") as f:
            f.write(originales)
            return True
    except Exception:
        return False

#Se crean las llaves publica y privada
def generar_y_guardar_llaves():
    privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open("privada.pem", "wb") as f:
        f.write(privada.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    publica = privada.public_key()
    with open("publica.pem", "wb") as f:
        f.write(publica.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

# Genera y guarda si no existen, luego carga
if not os.path.exists("privada.pem"):
    generar_y_guardar_llaves()

with open("privada.pem", "rb") as f:
    llave_privada = serialization.load_pem_private_key(f.read(), password=None)
llave_publica = llave_privada.public_key()

def firmar(ruta_archvio, ruta_firma):
    with open(ruta_archvio, "rb") as f:
        datos=f.read()

    firma=llave_privada.sign(
        datos,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    with open(ruta_archvio + ".sig", "wb") as f_sig:
        f_sig.write(firma)

#Se verifica si la llaves coinciden
def verificar(ruta_archivo, ruta_firma, llave_publica):
    with open(ruta_archivo, "rb") as f:
        datos=f.read()

    with open(ruta_firma, "rb") as f_sig:
        firma=f_sig.read()

    try:
        llave_publica.verify(
            firma,
            datos,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("Pasele mi loco")
    except:
        print("bro")


practica="practica.txt"
pw="KamenRiderBuild"
#---------------------Comentar para prueba de password
#-----Estas tambien:P
cifrar("practica.txt", pw)
firmar("practica.txt", llave_privada)
#--------
verificar("practica.txt", "practica.txt.sig", llave_publica)
print("Archivo cifrado como practica.txt.enc")
print(f"El hash del archivo es: {calcularHash(practica)}")
#------------------Comentar para probar password

#Prueba de password - Agreagar una contraseña incorrecta
#resultado = descifrar("practica.txt.enc", "Build)
#if resultado:
#    print("Descifrado exitoso")
#else:
#    print("Error: Contraseña incorrecta o archivo corrupto")
#Prueba de password


