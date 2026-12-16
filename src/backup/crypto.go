package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argon2Time       uint32 = 3
	argon2Memory     uint32 = 64 * 1024
	argon2Threads    uint8  = 4
	argon2KeyLen            = 32
	saltLen                 = 16
	backupHeaderSize        = 55
)

const EncryptionMethod = "AES-256-GCM"

func deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
}

func encryptArchive(plaintext []byte, password string) ([]byte, error) {
	return encryptArchiveBase(plaintext, password, "")
}

func encryptArchiveBase(plaintext []byte, password, base string) ([]byte, error) {
	if len(base) > 255 || strings.ContainsAny(base, "/\\") {
		return nil, fmt.Errorf("invalid base backup name")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := deriveKey(password, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	h := make([]byte, backupHeaderSize+len(base))
	copy(h, "BKUP1")
	copy(h[5:21], salt)
	binary.BigEndian.PutUint32(h[21:25], argon2Memory)
	binary.BigEndian.PutUint32(h[25:29], argon2Time)
	binary.BigEndian.PutUint32(h[29:33], uint32(argon2Threads))
	copy(h[33:45], nonce)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("key-id"))
	copy(h[45:53], []byte(hex.EncodeToString(mac.Sum(nil)[:4])))
	binary.BigEndian.PutUint16(h[53:55], uint16(len(base)))
	copy(h[55:], base)
	return append(h, gcm.Seal(nil, nonce, plaintext, h)...), nil
}

func decryptArchive(data []byte, password string) ([]byte, error) {
	if len(data) < backupHeaderSize || string(data[:5]) != "BKUP1" {
		return nil, fmt.Errorf("backup decryption: invalid header")
	}
	baseLen := int(binary.BigEndian.Uint16(data[53:55]))
	if baseLen > 255 || len(data) < backupHeaderSize+baseLen+16 {
		return nil, fmt.Errorf("backup decryption: truncated header or payload")
	}
	if strings.ContainsAny(string(data[55:55+baseLen]), "/\\") {
		return nil, fmt.Errorf("backup decryption: invalid base name")
	}
	m := binary.BigEndian.Uint32(data[21:25])
	t := binary.BigEndian.Uint32(data[25:29])
	p := binary.BigEndian.Uint32(data[29:33])
	if m < 8192 || m > 1048576 || t < 1 || t > 10 || p < 1 || p > 16 || m < 8*p {
		return nil, fmt.Errorf("backup decryption: unsafe Argon2 parameters")
	}
	key := argon2.IDKey([]byte(password), data[5:21], t, m, uint8(p), argon2KeyLen)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("key-id"))
	if !hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil)[:4])), data[45:53]) {
		return nil, fmt.Errorf("backup decryption: wrong password or corrupt key id")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	header := data[:backupHeaderSize+baseLen]
	return gcm.Open(nil, data[33:45], data[len(header):], header)
}

func sha256Hex(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
