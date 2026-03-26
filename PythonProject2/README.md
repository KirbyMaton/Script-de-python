# Script para generar archivos, calcular su hash, cifrarlo, y firmarlo.
Para modificar el nombre o contenido del documento
se tiene que hacer desde el mismo codigo.
Pero el funcionamiento es el siguiente:


1. Se crea el archivo con los parametros que el usuario brindo
2. Se calcula el hash mediante el algoritmo SHA-256, el cual lee el archivo en bloques para no saturar la memoria y genera un hexdigest
3. Luego hace un cifrado simetrico utilizando AES-GCM
   * Utiliza el algoritmo PBKDF2 que aplica 10,000 iteraciones de hashing
   * Luego genera un salt y nonce
   * Cifra los datos
   * Guarda todo en un archivo .enc
4. Despues lee los primeros bytes para recuperar el salt y nonce, reconstruye la llave e intenta descifrar
5. Despues de todo esto empieza la firma del documento
    * Gener un par de llaves RSA de 2048 bits y las guarda
    * Luego toma el archivo y crea una firma digital usando la llave privada y el esquema PSS
6. Al final verifica si las llaves coinciden