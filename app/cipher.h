#pragma once
#include <QByteArray>

// Implements the subscription decryption scheme used by Clash Mi:
//   key = MD5(password) hex (32 chars) -> 16 raw bytes
//   data = base64(16-byte IV || AES-128-CBC/PKCS7 ciphertext)
namespace Cipher {
QByteArray md5(const QByteArray &data);
QByteArray aes128CbcDecrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &ciphertext);
// Returns the decoded plaintext, or an empty array on any failure.
QByteArray decryptSubscription(const QByteArray &password, const QByteArray &base64Data);
}
