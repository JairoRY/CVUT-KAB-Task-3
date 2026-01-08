# Block Ciphers and Symmetric Encryption

This repository contains a C++ implementation for symmetric encryption and decryption using block ciphers. This project was developed as part of the Cryptography and Security (KAB) course at the Czech Technical University (CVUT) in Prague, during an academic exchange from the Universitat Politècnica de Catalunya (UPC).

The primary objective of this task is to implement a utility for encrypting and decrypting images in TGA format, specifically demonstrating the visual differences and security implications of various block cipher modes of operation.

## Project Structure

The repository contains the following source file:

* **TASK3_elyazjai.cpp**: The main source file containing the implementation of TGA image encryption and decryption logic using the OpenSSL EVP API.

**Image Files (.TGA)**

* **UCM8.TGA**, **homer-simpson.TGA**, **image_1.TGA**, **image_2.TGA**: Original source images used for encryption testing.
* **UCM8_enc_cbc.TGA**, **homer-simpson_enc_ecb.TGA**: Output images demonstrating the results of CBC and ECB encryption.
* **ref_1_enc_ecb.TGA**, **ref_7_dec_cbc.TGA**, **ref_8_dec_cbc.TGA**: Reference files used to verify the correctness of the encryption and decryption processes.

## Getting Started

### Prerequisites

You will need a C++ compiler and the OpenSSL development headers installed on your system.

On Ubuntu/Debian:

```bash
sudo apt-get install g++ libssl-dev

```

### Usage

1. **Clone the repository:**
```bash
git clone https://github.com/JairoRY/CVUT-KAB-Block-Ciphers.git
cd CVUT-KAB-Block-Ciphers

```


2. **Compile the program:**
Ensure you link the OpenSSL crypto library during compilation:
```bash
g++ TASK3_elyazjai.cpp -o task3 -lcrypto

```


3. **Run the utility:**
The program processes the image files to demonstrate the effects of different encryption modes:
```bash
./task3

```



## Implementation Details

The solution focuses on the following cryptographic and technical concepts:

* **OpenSSL EVP API**: Utilizing the high-level interface to handle encryption and decryption, which manages padding and block alignment automatically.
* **ECB vs. CBC Modes**: Demonstrating how Electronic Codebook (ECB) mode preserves patterns in structured data (like images) compared to Cipher Block Chaining (CBC) mode, which produces a pseudo-random output.
* **TGA Header Preservation**: Parsing the TGA file header to ensure that only pixel data is encrypted, allowing the encrypted file to still be recognized as a valid image by viewers.
* **Initialization Vectors (IV)**: Implementing IVs in CBC mode to ensure that the same plaintext encrypted multiple times results in different ciphertexts.
