#ifndef __PROGTEST__
#include <cstdlib>
#include <cstdio>
#include <cctype>
#include <climits>
#include <cstdint>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <unistd.h>
#include <string>
#include <memory>
#include <vector>
#include <fstream>
#include <cassert>
#include <cstring>

#include <openssl/evp.h>
#include <openssl/rand.h>

using namespace std;

struct crypto_config
{
	const char * m_crypto_function;
	std::unique_ptr<uint8_t[]> m_key;
	std::unique_ptr<uint8_t[]> m_IV;
	size_t m_key_len;
	size_t m_IV_len;
};

#endif /* _PROGTEST_ */

bool encrypt_decrypt ( const std::string & in_filename, const std::string & out_filename, crypto_config & config, int enc )
{
    // Open the input file for reading
    ifstream in_file(in_filename, ios::binary);
    if (!in_file.is_open()) {
        cerr << "Failed to open input file: " << in_filename << endl;
        return false;
    }

    // Calculate the size of the image without the header
    in_file.seekg(0, ios::end);
    int image_size = in_file.tellg();
    in_file.seekg(0, ios::beg);
    if (image_size < 18) {
        cerr << "Missing mandatory header" << endl;
        return false;
    }
    cout << image_size << endl;

    // Open the output file for writing
    ofstream out_file(out_filename, ios::binary);
    if (!out_file.is_open()) {
        cerr << "Failed to open output file: " << out_filename << endl;
        return false;
    }

    // Read the TGA header
    uint8_t header[18];
    in_file.read((char*)header, 18);
    if (!in_file.good()) {
        cerr << "Failed to read TGA header" << endl;
        return false;
    }

    // Get the cipher function
    const EVP_CIPHER* cipher = EVP_get_cipherbyname(config.m_crypto_function);
    if (cipher == nullptr) {
        cerr << "Invalid cipher: " << config.m_crypto_function << endl;
        return false;
    }

    // Generate key and IV if needed
    if ((int)config.m_key_len < EVP_CIPHER_key_length(cipher) || config.m_key == nullptr) {
        if (enc) {
            config.m_key = std::make_unique<uint8_t[]>(EVP_CIPHER_key_length(cipher));
            memset(config.m_key.get(), 0, EVP_CIPHER_key_length(cipher));
            config.m_key_len = EVP_CIPHER_key_length(cipher);
        }
        else return false;
    }
    if (EVP_CIPHER_iv_length(cipher) > 0) {
        if ((int)config.m_IV_len < EVP_CIPHER_iv_length(cipher) || config.m_IV == nullptr) {
            if (enc) {
                config.m_IV = std::make_unique<uint8_t[]>(EVP_CIPHER_iv_length(cipher));
                memset(config.m_IV.get(), 0, EVP_CIPHER_iv_length(cipher));
                config.m_IV_len = EVP_CIPHER_iv_length(cipher);
            }
            else return false;
        }
    }

    // Write the TGA header to the output file
    out_file.write((char*)header, 18);
    if (!out_file.good()) {
        cerr << "Failed to write TGA header" << endl;
        return false;
    }

    // Set up the encryption context
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        cerr << "Failed to create cipher context" << endl;
        return false;
    }
    if (EVP_CipherInit_ex(ctx, cipher, nullptr, config.m_key.get(), config.m_IV.get(), enc) != 1) {
        cerr << "Failed to initialize cipher context" << endl;
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // Encrypt the image data and write it to the output file
    int block = EVP_CIPHER_block_size(cipher);
    uint8_t* input_buffer = (uint8_t*)malloc(sizeof(uint8_t*) * block);
    uint8_t* output_buffer = (uint8_t*)malloc(sizeof(uint8_t*) * block);
    int bytes_read = block;
    while (bytes_read == block) {
        in_file.read((char*)input_buffer, block);
        if (in_file.bad()) {
            cerr << "Failed to read image data" << endl;
            EVP_CIPHER_CTX_free(ctx);
            free(input_buffer);
            free(output_buffer);
            return false;
        }
        bytes_read = in_file.gcount();
        int out_len;
        if (EVP_CipherUpdate(ctx, output_buffer, &out_len, input_buffer, bytes_read) != 1) {
            cerr << "Failed to encrypt/decrypt image data" << endl;
            EVP_CIPHER_CTX_free(ctx);
            free(input_buffer);
            free(output_buffer);
            return false;
        }
        out_file.write((char*)output_buffer, out_len);
        if (!out_file.good()) {
            cerr << "Failed to write encrypted/decrypted data" << endl;
            EVP_CIPHER_CTX_free(ctx);
            free(input_buffer);
            free(output_buffer);
            return false;
        }
    }
    int final_len;
    if (EVP_CipherFinal_ex(ctx, output_buffer, &final_len) != 1) {
        cerr << "Failed to finalize encryption/decryption" << endl;
        EVP_CIPHER_CTX_free(ctx);
        free(input_buffer);
        free(output_buffer);
        return false;
    }
    out_file.write((char*)output_buffer, final_len);
    if (!out_file.good()) {
        cerr << "Failed to write encrypted/decrypted data" << endl;
        EVP_CIPHER_CTX_free(ctx);
        free(input_buffer);
        free(output_buffer);
        return false;
    }

    // Clean up
    EVP_CIPHER_CTX_free(ctx);
    free(input_buffer);
    free(output_buffer);

    return true;
}

bool encrypt_data ( const std::string & in_filename, const std::string & out_filename, crypto_config & config )
{
    return encrypt_decrypt(in_filename, out_filename, config, 1);
}

bool decrypt_data ( const std::string & in_filename, const std::string & out_filename, crypto_config & config )
{
    return encrypt_decrypt(in_filename, out_filename, config, 0);
}


#ifndef __PROGTEST__

bool compare_files ( const char * name1, const char * name2 )
{
    // Open the input files in binary mode
    std::ifstream file1(name1, std::ios::binary);
    std::ifstream file2(name2, std::ios::binary);

    // Read the files into vectors
    std::vector<char> data1((std::istreambuf_iterator<char>(file1)), std::istreambuf_iterator<char>());
    std::vector<char> data2((std::istreambuf_iterator<char>(file2)), std::istreambuf_iterator<char>());

    // Compare the file contents
    if (data1.size() != data2.size()) {
        cerr << "Size 1: " << data1.size() << " Size 2: " << data2.size() << endl;
        return false;
    }
    for (size_t i = 0; i < data1.size(); ++i) {
        if (data1[i] != data2[i]) {
            cerr << "There is a mismatch in the byte " << i << endl;
            return false;
        }
    }
    return true;
}

int main ( void )
{
	crypto_config config {nullptr, nullptr, nullptr, 0, 0};

	// ECB mode
	config.m_crypto_function = "AES-128-ECB";
	config.m_key = std::make_unique<uint8_t[]>(16);
 	memset(config.m_key.get(), 0, 16);
	config.m_key_len = 16;

	assert( encrypt_data  ("homer-simpson.TGA", "out_file.TGA", config) &&
			compare_files ("out_file.TGA", "homer-simpson_enc_ecb.TGA") );
    
	assert( decrypt_data  ("homer-simpson_enc_ecb.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "homer-simpson.TGA") );
    
    assert( encrypt_data  ("UCM8.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "UCM8_enc_ecb.TGA") );
    
    assert( decrypt_data  ("UCM8_enc_ecb.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "UCM8.TGA") );
    
    assert( encrypt_data  ("image_1.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "ref_1_enc_ecb.TGA") );

    assert( encrypt_data  ("image_2.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "ref_2_enc_ecb.TGA") );

    assert( decrypt_data ("image_3_enc_ecb.TGA", "out_file.TGA", config)  &&
    	    compare_files("out_file.TGA", "ref_3_dec_ecb.TGA") );

    assert( decrypt_data ("image_4_enc_ecb.TGA", "out_file.TGA", config)  &&
    	    compare_files("out_file.TGA", "ref_4_dec_ecb.TGA") );

	// CBC mode
	config.m_crypto_function = "AES-128-CBC";
	config.m_IV = std::make_unique<uint8_t[]>(16);
	config.m_IV_len = 16;
	memset(config.m_IV.get(), 0, 16);
    
    assert( encrypt_data  ("UCM8.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "UCM8_enc_cbc.TGA") );
    
    assert( decrypt_data  ("UCM8_enc_cbc.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "UCM8.TGA") );
    
    assert( encrypt_data  ("homer-simpson.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "homer-simpson_enc_cbc.TGA") );
    
    assert( decrypt_data  ("homer-simpson_enc_cbc.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "homer-simpson.TGA") );
    
    assert( encrypt_data  ("image_1.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "ref_5_enc_cbc.TGA") );

    assert( encrypt_data  ("image_2.TGA", "out_file.TGA", config) &&
    		compare_files ("out_file.TGA", "ref_6_enc_cbc.TGA") );

    assert( decrypt_data ("image_7_enc_cbc.TGA", "out_file.TGA", config)  &&
    	    compare_files("out_file.TGA", "ref_7_dec_cbc.TGA") );

    assert( decrypt_data ("image_8_enc_cbc.TGA", "out_file.TGA", config)  &&
    	    compare_files("out_file.TGA", "ref_8_dec_cbc.TGA") );
	return 0;
}

#endif /* _PROGTEST_ */
