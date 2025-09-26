#!/bin/bash
set -e

# Compilar
echo "Compilando..."
g++ src/EncriptacionParalela.cpp -o run/EncriptacionParalela -lssl -lcrypto -lpthread

# Crear archivo de prueba
echo "Creando archivo de prueba..."
echo "Este es un archivo de prueba para encriptar con hilos POSIX." > data/paralelismo_teoria.txt

# Ejecutar encriptación
echo "Encriptando..."
./run/EncriptacionParalela <<EOF
1
4
EOF

# Ejecutar desencriptación
echo "Desencriptando..."
./run/EncriptacionParalela <<EOF
2
4
EOF

# Verificar igualdad
echo "Comparando archivos..."
if diff data/paralelismo_teoria.txt data/salida_dec.txt > /dev/null ; then
    echo "✅ Archivos coinciden. Encriptación y desencriptación correctas."
else
    echo "❌ Archivos no coinciden."
fi
