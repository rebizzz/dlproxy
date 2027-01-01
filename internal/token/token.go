package token

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	Version        = 1
	maxTokenSize   = 16 << 10
	clockSkew      = 30 * time.Second
	minSecretBytes = 16
)

var versionTag = fmt.Sprintf("v%d", Version)

var (
	ErrInvalidFormat       = errors.New("invalid token format")
	ErrUnsupportedVer      = errors.New("unsupported token version")
	ErrBadSignature        = errors.New("invalid token signature")
	ErrExpired             = errors.New("token expired")
	ErrNotYetValid         = errors.New("token not yet valid")
	ErrIPMismatch          = errors.New("client ip not allowed for token")
	ErrASNMismatch         = errors.New("client asn not allowed for token")
	ErrInvalidTarget       = errors.New("invalid target url")
	ErrTokenTooLong        = errors.New("token too large")
	ErrInvalidClientIP     = errors.New("invalid client ip")
	ErrInvalidTTL          = errors.New("ttl must be at least 1s")
	ErrInvalidMaxDownloads = errors.New("max_downloads must be non-negative")
)

type keyPair struct {
	aesKey  [32]byte
	hmacKey [32]byte
}

// KeyRing holds versioned secrets and is safe for concurrent use.
type KeyRing struct {
	activeID int
	keys     map[int]keyPair
}

func NewKeyRing(activeID int, secrets map[int]string) (*KeyRing, error) {
	if len(secrets) == 0 {
		return nil, errors.New("at least one secret key is required")
	}
	if _, ok := secrets[activeID]; !ok {
		return nil, fmt.Errorf("active key id %d not present in key map", activeID)
	}
	keys := make(map[int]keyPair, len(secrets))
	for id, raw := range secrets {
		if len(raw) < minSecretBytes {
			return nil, fmt.Errorf("key %d must be at least %d bytes", id, minSecretBytes)
		}
		kp, err := deriveKeyPair([]byte(raw))
		if err != nil {
			return nil, fmt.Errorf("key %d: %w", id, err)
		}
		keys[id] = kp
	}
	return &KeyRing{activeID: activeID, keys: keys}, nil
}

func deriveKeyPair(secret []byte) (keyPair, error) {
	var kp keyPair
	aesKey, err := hkdf.Key(sha256.New, secret, nil, "dlproxy aes key v1", len(kp.aesKey))
	if err != nil {
		return keyPair{}, err
	}
	hmacKey, err := hkdf.Key(sha256.New, secret, nil, "dlproxy hmac key v1", len(kp.hmacKey))
	if err != nil {
		return keyPair{}, err
	}
	copy(kp.aesKey[:], aesKey)
	copy(kp.hmacKey[:], hmacKey)
	return kp, nil
}

type claims struct {
	Version      int    `json:"v"`
	KeyID        int    `json:"k"`
	IssuedAt     int64  `json:"i"`
	ExpiresAt    int64  `json:"x"`
	BoundIP      string `json:"ip,omitempty"`
	BoundASN     uint32 `json:"as,omitempty"`
	MaxDownloads int    `json:"m,omitempty"`
	ID           string `json:"jti,omitempty"`
	Filename     string `json:"f,omitempty"`
	Ciphertext   string `json:"c"`
}

type MintRequest struct {
	TargetURL    string
	Filename     string
	ClientIP     string
	ASN          uint32
	MaxDownloads int
	TTL          time.Duration
	Now          time.Time
}

type VerifiedToken struct {
	ID           string
	KeyID        int
	TargetURL    string
	Filename     string
	IssuedAt     time.Time
	ExpiresAt    time.Time
	BoundIP      string
	BoundASN     uint32
	MaxDownloads int
}

// Seal encrypts the target URL into a versioned, signed token.
func (kr *KeyRing) Seal(req MintRequest) (string, error) {
	if err := validateTargetURL(req.TargetURL); err != nil {
		return "", err
	}
	if req.TTL < time.Second {
		return "", ErrInvalidTTL
	}
	if req.MaxDownloads < 0 {
		return "", ErrInvalidMaxDownloads
	}
	if req.ClientIP != "" {
		if _, err := parseIPOrPrefix(req.ClientIP); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidClientIP, err)
		}
	}

	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var id string
	if req.MaxDownloads > 0 {
		var raw [12]byte
		if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
			return "", err
		}
		id = base64.RawURLEncoding.EncodeToString(raw[:])
	}

	kp := kr.keys[kr.activeID]
	encrypted, err := encryptAESGCM(kp.aesKey[:], []byte(req.TargetURL))
	if err != nil {
		return "", err
	}

	payload, err := json.Marshal(claims{
		Version:      Version,
		KeyID:        kr.activeID,
		IssuedAt:     now.Unix(),
		ExpiresAt:    now.Add(req.TTL).Unix(),
		BoundIP:      req.ClientIP,
		BoundASN:     req.ASN,
		MaxDownloads: req.MaxDownloads,
		ID:           id,
		Filename:     req.Filename,
		Ciphertext:   base64.RawURLEncoding.EncodeToString(encrypted),
	})
	if err != nil {
		return "", err
	}

	body := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := versionTag + "." + body
	signature := computeHMAC(kp.hmacKey[:], []byte(signingInput))
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
	if len(token) > maxTokenSize {
		return "", ErrTokenTooLong
	}
	return token, nil
}

func (kr *KeyRing) Open(rawToken string, clientIP netip.Addr, now time.Time) (*VerifiedToken, error) {
	return kr.OpenWithASN(rawToken, clientIP, 0, now)
}

func (kr *KeyRing) OpenWithASN(rawToken string, clientIP netip.Addr, clientASN uint32, now time.Time) (*VerifiedToken, error) {
	if len(rawToken) > maxTokenSize {
		return nil, ErrInvalidFormat
	}
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidFormat
	}
	if parts[0] != versionTag {
		return nil, ErrUnsupportedVer
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidFormat
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidFormat
	}

	signingInput := parts[0] + "." + parts[1]
	keyID, kp, ok := kr.verifySignature([]byte(signingInput), signature)
	if !ok {
		return nil, ErrBadSignature
	}

	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, ErrInvalidFormat
	}
	if c.Version != Version || c.KeyID != keyID {
		return nil, ErrBadSignature
	}
	if c.ExpiresAt <= c.IssuedAt {
		return nil, ErrInvalidFormat
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	unixNow := now.Unix()
	skew := int64(clockSkew / time.Second)
	if unixNow > c.ExpiresAt+skew {
		return nil, ErrExpired
	}
	if c.IssuedAt > unixNow+skew {
		return nil, ErrNotYetValid
	}

	if c.BoundIP != "" {
		prefix, err := parseIPOrPrefix(c.BoundIP)
		if err != nil {
			return nil, ErrInvalidClientIP
		}
		if !clientIP.IsValid() || !prefix.Contains(clientIP.Unmap()) {
			return nil, ErrIPMismatch
		}
	}
	if c.BoundASN != 0 && clientASN != c.BoundASN {
		return nil, ErrASNMismatch
	}

	ciphertext, err := base64.RawURLEncoding.DecodeString(c.Ciphertext)
	if err != nil {
		return nil, ErrInvalidFormat
	}
	plaintext, err := decryptAESGCM(kp.aesKey[:], ciphertext)
	if err != nil {
		return nil, ErrBadSignature
	}

	return &VerifiedToken{
		ID:           c.ID,
		KeyID:        c.KeyID,
		TargetURL:    string(plaintext),
		Filename:     c.Filename,
		IssuedAt:     time.Unix(c.IssuedAt, 0).UTC(),
		ExpiresAt:    time.Unix(c.ExpiresAt, 0).UTC(),
		BoundIP:      c.BoundIP,
		BoundASN:     c.BoundASN,
		MaxDownloads: c.MaxDownloads,
	}, nil
}

func (kr *KeyRing) verifySignature(input, signature []byte) (int, keyPair, bool) {
	for id, kp := range kr.keys {
		if hmac.Equal(signature, computeHMAC(kp.hmacKey[:], input)) {
			return id, kp, true
		}
	}
	return 0, keyPair{}, false
}

func validateTargetURL(raw string) error {
	target, err := url.Parse(raw)
	if err != nil || target.Host == "" {
		return ErrInvalidTarget
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return ErrInvalidTarget
	}
	if target.User != nil {
		return ErrInvalidTarget
	}
	return nil
}

func parseIPOrPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func computeHMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func encryptAESGCM(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptAESGCM(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < aead.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce := ciphertext[:aead.NonceSize()]
	return aead.Open(nil, nonce, ciphertext[aead.NonceSize():], nil)
}
