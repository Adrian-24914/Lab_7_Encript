/*
*-----------------------------------------------------------
* EncriptacionParalela.cpp
*-----------------------------------------------------------
* UNIVERSIDAD DEL VALLE DE GUATEMALA
* Facultad de Ingenieria
* Departamento de Ciencias de la Computacion
*
* Adrian Penagos 24914
*
* Descripcion:
* Programa que encripta y desencripta archivos en bloques
* utilizando AES-256-CTR con hilos POSIX.
* Se asegura el orden correcto de los bloques y sincronización
* en la escritura de resultados.
*-----------------------------------------------------------
*/

#include <iostream>
#include <fstream>
#include <vector>
#include <pthread.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <cstring>
#include <chrono>
using namespace std;

// ---------------------------
// Variables globales
// ---------------------------
struct Bloque {
    int id;
    vector<unsigned char> datos;
    vector<unsigned char> resultado;
};

vector<Bloque> bloques;       // Bloques de trabajo
vector<unsigned char> key(32); // Clave AES 256 bits
vector<unsigned char> iv(16);  // Vector de inicialización
pthread_mutex_t mutex_escritura; // Para sincronización

// ---------------------------
// Función de encriptación por bloque
// ---------------------------
void* encriptarBloque(void* arg) {
    Bloque* b = (Bloque*)arg;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int len, ciphertext_len;

    b->resultado.resize(b->datos.size() + EVP_MAX_BLOCK_LENGTH);

    // AES-256-CTR permite encriptar bloques de manera independiente
    EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key.data(), iv.data());
    EVP_EncryptUpdate(ctx, b->resultado.data(), &len, b->datos.data(), b->datos.size());
    ciphertext_len = len;
    // No se requiere EVP_EncryptFinal_ex en CTR
    b->resultado.resize(ciphertext_len);

    EVP_CIPHER_CTX_free(ctx);
    pthread_exit(NULL);
}

// ---------------------------
// Función de desencriptación por bloque
// ---------------------------
void* desencriptarBloque(void* arg) {
    Bloque* b = (Bloque*)arg;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int len, plaintext_len;

    b->resultado.resize(b->datos.size() + EVP_MAX_BLOCK_LENGTH);

    // En CTR, desencriptar = encriptar (XOR con keystream)
    EVP_DecryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key.data(), iv.data());
    EVP_DecryptUpdate(ctx, b->resultado.data(), &len, b->datos.data(), b->datos.size());
    plaintext_len = len;
    // No se requiere EVP_DecryptFinal_ex en CTR
    b->resultado.resize(plaintext_len);

    EVP_CIPHER_CTX_free(ctx);
    pthread_exit(NULL);
}

// ---------------------------
// División del archivo en bloques
// ---------------------------
vector<Bloque> dividirBuffer(const vector<unsigned char>& buffer, size_t tamBloque) {
    vector<Bloque> partes;
    int id = 0;
    for (size_t i = 0; i < buffer.size(); i += tamBloque) {
        size_t sizeBloque = min(tamBloque, buffer.size() - i);
        vector<unsigned char> sub(buffer.begin() + i, buffer.begin() + i + sizeBloque);
        partes.push_back({id++, sub, {}});
    }
    return partes;
}

// ---------------------------
// Escritura ordenada de bloques
// ---------------------------
void escribirArchivo(const string& nombre, const vector<Bloque>& bloques, bool guardarIV) {
    ofstream outFile(nombre, ios::binary);
    if (guardarIV) {
        outFile.write((char*)iv.data(), iv.size());
    }
    for (auto& b : bloques) {
        outFile.write((char*)b.resultado.data(), b.resultado.size());
    }
    outFile.close();
}

// ---------------------------
// Menú principal
// ---------------------------
int main() {
    int opcion;
    bool salir = false;

    while (!salir) {
        cout << "==== MENU ====\n";
        cout << "1. Encriptar archivo\n";
        cout << "2. Desencriptar archivo\n";
        cout << "3. Salir\n";
        cout << "Opcion: ";
        cin >> opcion;

        string archivoEntrada, archivoSalida;
        int numHilos;
        size_t tamBloque = 1024 * 1024; // 1MB

        if (opcion == 1) {
            cout << "Ingrese numero de hilos: ";
            cin >> numHilos;

            archivoEntrada = "data/paralelismo_teoria.txt";
            archivoSalida = "data/salida.enc";

            // Generar clave y IV
            RAND_bytes(key.data(), key.size());
            RAND_bytes(iv.data(), iv.size());

            // Leer archivo completo
            ifstream inFile(archivoEntrada, ios::binary);
            if (!inFile) {
                cerr << "No se pudo abrir el archivo " << archivoEntrada << endl;
                continue;
            }
            vector<unsigned char> contenido((istreambuf_iterator<char>(inFile)),
                                            istreambuf_iterator<char>());
            inFile.close();

            bloques = dividirBuffer(contenido, tamBloque);

            // Lanzar hilos
            vector<pthread_t> hilos(bloques.size());
            auto inicio = chrono::high_resolution_clock::now();
            for (size_t i = 0; i < bloques.size(); i++) {
                pthread_create(&hilos[i], NULL, encriptarBloque, (void*)&bloques[i]);
            }
            for (size_t i = 0; i < bloques.size(); i++) {
                pthread_join(hilos[i], NULL);
            }
            auto fin = chrono::high_resolution_clock::now();

            escribirArchivo(archivoSalida, bloques, true);
            cout << "Archivo encriptado guardado en " << archivoSalida << endl;

            cout << "Clave (hex): ";
            for (auto c : key) printf("%02x", c);
            cout << endl;

            chrono::duration<double> duracion = fin - inicio;
            cout << "Tiempo de ejecucion: " << duracion.count() << " s" << endl;
        }
        else if (opcion == 2) {
            cout << "Ingrese numero de hilos: ";
            cin >> numHilos;

            archivoEntrada = "data/salida.enc";
            archivoSalida = "data/salida_dec.txt";

            // Leer archivo completo
            ifstream inFile(archivoEntrada, ios::binary);
            if (!inFile) {
                cerr << "No se pudo abrir el archivo " << archivoEntrada << endl;
                continue;
            }

            // Leer IV
            inFile.read((char*)iv.data(), iv.size());
            if (inFile.gcount() != (streamsize)iv.size()) {
                cerr << "Archivo muy corto, no contiene IV." << endl;
                inFile.close();
                continue;
            }

            // Leer ciphertext
            vector<unsigned char> contenido((istreambuf_iterator<char>(inFile)),
                                            istreambuf_iterator<char>());
            inFile.close();

            bloques = dividirBuffer(contenido, tamBloque);

            // Lanzar hilos
            vector<pthread_t> hilos(bloques.size());
            auto inicio = chrono::high_resolution_clock::now();
            for (size_t i = 0; i < bloques.size(); i++) {
                pthread_create(&hilos[i], NULL, desencriptarBloque, (void*)&bloques[i]);
            }
            for (size_t i = 0; i < bloques.size(); i++) {
                pthread_join(hilos[i], NULL);
            }
            auto fin = chrono::high_resolution_clock::now();

            escribirArchivo(archivoSalida, bloques, false);
            cout << "Archivo desencriptado guardado en " << archivoSalida << endl;

            chrono::duration<double> duracion = fin - inicio;
            cout << "Tiempo de ejecucion: " << duracion.count() << " s" << endl;
        }
        else if (opcion == 3) {
            cout << "Saliendo del programa..." << endl;
            salir = true;
        }
        else {
            cout << "Opcion invalida." << endl;
        }
    }

    return 0;
}
